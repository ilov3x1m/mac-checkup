#include <time.h>
#include "CSensors.h"

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/IOKitLib.h>
#include <string.h>

// ---------------------------------------------------------------- temperatures
// Apple has no public call for this. These are the same private functions that
// open-source monitors use on Apple silicon.

typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;

extern IOHIDEventSystemClientRef IOHIDEventSystemClientCreate(CFAllocatorRef);
extern int IOHIDEventSystemClientSetMatching(IOHIDEventSystemClientRef, CFDictionaryRef);
extern CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef);
extern CFTypeRef IOHIDServiceClientCopyProperty(IOHIDServiceClientRef, CFStringRef);
extern IOHIDEventRef IOHIDServiceClientCopyEvent(IOHIDServiceClientRef, int64_t, int32_t, int64_t);
extern double IOHIDEventGetFloatValue(IOHIDEventRef, int32_t);

enum { kTemperatureEvent = 15, kAppleVendorPage = 0xff00, kTemperatureSensor = 5 };

int mc_read_temperatures(mc_temperature *out, int max) {
    IOHIDEventSystemClientRef client = IOHIDEventSystemClientCreate(kCFAllocatorDefault);
    if (!client) return 0;

    int page = kAppleVendorPage, usage = kTemperatureSensor;
    CFNumberRef values[2] = {CFNumberCreate(NULL, kCFNumberIntType, &page), CFNumberCreate(NULL, kCFNumberIntType, &usage)};
    CFStringRef keys[2] = {CFSTR("PrimaryUsagePage"), CFSTR("PrimaryUsage")};
    CFDictionaryRef match = CFDictionaryCreate(NULL, (const void **)keys, (const void **)values, 2,
                                               &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    IOHIDEventSystemClientSetMatching(client, match);

    int found = 0;
    CFArrayRef services = IOHIDEventSystemClientCopyServices(client);
    CFIndex count = services ? CFArrayGetCount(services) : 0;
    for (CFIndex i = 0; i < count && found < max; i++) {
        IOHIDServiceClientRef service = (IOHIDServiceClientRef)CFArrayGetValueAtIndex(services, i);
        IOHIDEventRef event = IOHIDServiceClientCopyEvent(service, kTemperatureEvent, 0, 0);
        if (!event) continue;
        CFTypeRef name = IOHIDServiceClientCopyProperty(service, CFSTR("Product"));
        if (name && CFGetTypeID(name) == CFStringGetTypeID() &&
            CFStringGetCString(name, out[found].name, sizeof out[found].name, kCFStringEncodingUTF8)) {
            out[found].celsius = IOHIDEventGetFloatValue(event, kTemperatureEvent << 16);
            found++;
        }
        if (name) CFRelease(name);
        CFRelease(event);
    }
    if (services) CFRelease(services);
    CFRelease(match);
    CFRelease(values[0]);
    CFRelease(values[1]);
    CFRelease(client);
    return found;
}

// ------------------------------------------------------------------------ fans
// The SMC is the chip that runs the fans. It answers questions about four-letter keys.

typedef struct {
    uint32_t key;
    uint8_t version[8];
    uint8_t limits[16];
    struct { uint32_t size, type; uint8_t attributes; } info;
    uint8_t result, status, command;
    uint32_t data32;
    uint8_t bytes[32];
} SMCMessage;

enum { kSMCCall = 2, kSMCReadValue = 5, kSMCReadInfo = 9, kSMCKeyNotFound = 132 };

static uint32_t smc_key(const char *text) {
    return (uint32_t)text[0] << 24 | (uint32_t)text[1] << 16 | (uint32_t)text[2] << 8 | (uint32_t)text[3];
}

// 1 = read, 0 = this Mac has no such key, -1 = the SMC did not answer.
static int smc_read(const char *key, SMCMessage *answer) {
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSMC"));
    if (!service) return -1;
    io_connect_t connection = 0;
    kern_return_t opened = IOServiceOpen(service, mach_task_self(), 0, &connection);
    IOObjectRelease(service);
    if (opened != KERN_SUCCESS) return -1;

    SMCMessage question = {0}, info = {0};
    size_t size = sizeof(SMCMessage);
    int outcome = -1;
    question.key = smc_key(key);
    question.command = kSMCReadInfo;
    if (IOConnectCallStructMethod(connection, kSMCCall, &question, sizeof question, &info, &size) == KERN_SUCCESS) {
        if (info.result == kSMCKeyNotFound) {
            outcome = 0;
        } else if (info.result == 0) {
            question.info.size = info.info.size;
            question.command = kSMCReadValue;
            size = sizeof(SMCMessage);
            memset(answer, 0, sizeof *answer);
            if (IOConnectCallStructMethod(connection, kSMCCall, &question, sizeof question, answer, &size) == KERN_SUCCESS &&
                answer->result == 0) {
                answer->info = info.info;
                outcome = 1;
            }
        }
    }
    IOServiceClose(connection);
    return outcome;
}

int mc_fan_count(void) {
    SMCMessage answer;
    int outcome = smc_read("FNum", &answer);
    return outcome == 1 ? answer.bytes[0] : outcome;
}

double mc_fan_speed(int index) {
    if (index < 0 || index > 9) return -1;
    char key[5] = {'F', (char)('0' + index), 'A', 'c', 0};
    SMCMessage answer;
    if (smc_read(key, &answer) != 1) return -1;
    if (answer.info.type == smc_key("flt ") && answer.info.size == 4) {
        float speed;
        memcpy(&speed, answer.bytes, 4);
        return speed;
    }
    // Older Macs store the speed as a big-endian number with two binary decimals.
    return ((answer.bytes[0] << 8) | answer.bytes[1]) / 4.0;
}

// ------------------------------------------------------------------------- SSD
// The drive keeps a standard NVMe health page. Apple hands it out through a plug-in.

#define SMART_CLIENT CFUUIDGetConstantUUIDWithBytes(NULL, 0xAA, 0x0F, 0xA6, 0xF9, 0xC2, 0xD6, 0x45, 0x7F, \
                                                    0xB1, 0x0B, 0x59, 0xA1, 0x32, 0x53, 0x29, 0x2F)
#define SMART_INTERFACE CFUUIDGetConstantUUIDWithBytes(NULL, 0xCC, 0xD1, 0xDB, 0x19, 0xFD, 0x9A, 0x4D, 0xAF, \
                                                       0xBF, 0x95, 0x12, 0x45, 0x4B, 0x23, 0x0A, 0xB6)

typedef struct {
    IUNKNOWN_C_GUTS;
    UInt16 version, revision;
    IOReturn (*SMARTReadData)(void *self, void *page);
} SmartInterface;

static uint64_t read64(const uint8_t *bytes) {
    uint64_t value;
    memcpy(&value, bytes, 8);
    return value;
}

bool mc_read_ssd(mc_ssd *out) {
    CFMutableDictionaryRef match = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFMutableDictionaryRef wanted = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(wanted, CFSTR("NVMe SMART Capable"), kCFBooleanTrue);
    CFDictionarySetValue(match, CFSTR(kIOPropertyMatchKey), wanted);
    CFRelease(wanted);
    io_service_t drive = IOServiceGetMatchingService(kIOMainPortDefault, match);  // releases `match`
    if (!drive) return false;

    bool ok = false;
    IOCFPlugInInterface **plugin = NULL;
    SInt32 score = 0;
    if (IOCreatePlugInInterfaceForService(drive, SMART_CLIENT, kIOCFPlugInInterfaceID, &plugin, &score) == KERN_SUCCESS && plugin) {
        SmartInterface **smart = NULL;
        (*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(SMART_INTERFACE), (LPVOID *)&smart);
        if (smart) {
            uint8_t page[512] = {0};
            if ((*smart)->SMARTReadData(smart, page) == kIOReturnSuccess) {
                out->critical_warning = page[0];
                out->temperature_celsius = (page[1] | page[2] << 8) - 273;
                out->spare_percent = page[3];
                out->spare_threshold = page[4];
                out->percent_used = page[5];
                out->bytes_written = read64(page + 48) * 512000;  // counted in units of 512,000 bytes
                out->power_on_hours = read64(page + 128);
                out->media_errors = read64(page + 160);
                ok = true;
            }
            (*smart)->Release(smart);
        }
        IODestroyPlugInInterface(plugin);
    }
    IOObjectRelease(drive);
    return ok;
}

// Used by the cooling test. Sixteen independent multiply-and-add chains keep every maths unit
// of the core busy, which heats a chip far more than ordinary programs do.
typedef float four_floats __attribute__((vector_size(16)));

float mc_hard_work(void) {
    static volatile float seed = 1.5f;
    const four_floats factor = { 0.999f, 0.998f, 0.997f, 0.996f }, step = { 0.001f, 0.002f, 0.003f, 0.004f };
    four_floats chain[16];
    for (int i = 0; i < 16; i++) chain[i] = (four_floats){ seed, seed + i, seed, seed + i };
    for (int round = 0; round < 1000000; round++) {
        #pragma clang loop unroll(full)
        for (int i = 0; i < 16; i++) chain[i] = chain[i] * factor + step;
    }
    float total = 0;
    for (int i = 0; i < 16; i++) total += chain[i][0] + chain[i][1] + chain[i][2] + chain[i][3];
    return total;
}

double mc_thread_seconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now) != 0) return 0;
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}
