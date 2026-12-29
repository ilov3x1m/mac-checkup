// Reads the parts of a Mac that Swift cannot reach directly.
// Everything here only reads. Nothing changes a setting, and nothing needs an admin password.
#ifndef CSENSORS_H
#define CSENSORS_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char name[64];
    double celsius;
} mc_temperature;

typedef struct {
    uint8_t critical_warning;   // 0 means the drive reports no problem
    int temperature_celsius;
    int spare_percent;          // spare blocks left
    int spare_threshold;        // the drive warns below this
    int percent_used;           // 0 when new, 100 at the end of its rated life
    uint64_t bytes_written;
    uint64_t power_on_hours;
    uint64_t media_errors;      // data the drive could not read back correctly
} mc_ssd;

// Fills `out` and returns how many sensors answered.
int mc_read_temperatures(mc_temperature *out, int max);

// Number of fans. 0 means the Mac has none, -1 means it could not be read.
int mc_fan_count(void);

// Speed of one fan in turns per minute, or -1.
double mc_fan_speed(int index);

// Health report of the built-in SSD. Returns false if the drive does not answer.
bool mc_read_ssd(mc_ssd *out);

/// About a millisecond of the hardest work a processor core can do. The result is meaningless.
float mc_hard_work(void);

/// Seconds of processor time the calling thread has used so far.
double mc_thread_seconds(void);

#endif
