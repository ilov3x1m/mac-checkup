import CoreImage.CIFilterBuiltins
import SwiftUI
import Tunnel
import UniformTypeIdentifiers

struct VPNPage: View {
    @EnvironmentObject private var vpn: VPNModel

    var body: some View {
        PageTitle("VPN", "Sends all internet traffic of this Mac through an encrypted tunnel.")
        if vpn.isBlocked, !vpn.state.isBusy { RepairCard() }
        if let saved = vpn.saved {
            if let server = saved.own, server.host.isEmpty { ServerSetUp(server: server) }
            else {
                MainVPNCard(saved: saved)
                if vpn.state.isOn { ProofCard(blocksLeaks: saved.blocksLeaks) }
            }
        } else if vpn.isLoaded { AddVPN() }
        else { ProgressView().controlSize(.small) }
        if let problem = vpn.problem { ProblemText(problem) }
        ForEach(vpn.notes, id: \.self) { Text($0).foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true) }
        if let saved = vpn.saved, saved.config != nil { VPNSettings(saved: saved) }
        Text("A VPN hides your traffic from the network you are on. The company or server at the other end sees it instead, so choose one you trust. A VPN does not stop viruses.\nMac Checkup speaks the WireGuard protocol. WireGuard is a registered trademark of Jason A. Donenfeld, who has nothing to do with this app.")
            .font(.system(size: 11)).foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
            .onAppear { vpn.load() }
    }
}

// MARK: The first steps

struct AddVPN: View {
    @EnvironmentObject private var vpn: VPNModel
    @State private var isPicking = false
    @State private var isOver = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("With a VPN company").fontWeight(.semibold)
            Text("Many companies offer their service as a WireGuard file, Proton VPN even for free accounts. Look for “WireGuard configuration” on the company's website, download the file and drop it here.")
                .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button("Choose the file…") { isPicking = true }.buttonStyle(MainButton())
                // With its own button, macOS knows that the person wants this, and does not ask.
                PasteButton(payloadType: String.self) { texts in Task { @MainActor in vpn.add(pasted: texts.first ?? "") } }
                    .labelStyle(.titleOnly).controlSize(.large).buttonBorderShape(.capsule).accessibilityLabel("Paste the settings from the clipboard")
            }
        }
        .padding(16).card()
        .overlay(RoundedRectangle(cornerRadius: Theme.corner).stroke(isOver ? Theme.accent : .clear, lineWidth: 2))
        .dropDestination(for: URL.self) { files, _ in files.first.map(vpn.add(file:)); return true } isTargeted: { isOver = $0 }
        .fileImporter(isPresented: $isPicking, allowedContentTypes: [.item]) { result in if let file = try? result.get() { vpn.add(file: file) } }

        VStack(alignment: .leading, spacing: 10) {
            Text("With a server of your own").fontWeight(.semibold)
            Text("Rent a small Linux server, and Mac Checkup turns it into your own VPN. Nobody else uses it, and no VPN company sees your traffic. It also works for your phone.")
                .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
            Button("Set up a server…") { vpn.makeOwnServer() }.buttonStyle(QuietButton())
        }
        .padding(16).card()
    }
}

struct ServerSetUp: View {
    @EnvironmentObject private var vpn: VPNModel
    let server: OwnServer
    @State private var address = ""
    @State private var isWrong = false
    @State private var isCopied = false
    @State private var isRemoving = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            if let script = server.script {
                step(1, "Copy the set-up script", "It contains the keys of your server, so do not share it with anybody.") {
                    Button(isCopied ? "Copied" : "Copy script") { copy(script) }.buttonStyle(MainButton())
                }
                step(2, "Create the server", "Any hosting company will do. Oracle offers small servers for free, others usually ask a few dollars a month. Choose Ubuntu 24.04 or Debian 12. Paste the script into the box called “user data”, “cloud-init” or “startup script”. If the company has a firewall, let UDP port \(String(TunnelConfig.usualPort)) through.") { EmptyView() }
            }
            step(server.script == nil ? 1 : 3, "Enter its address", "The company shows it as “public IP address”. A new server needs about three minutes to set itself up.") {
                HStack(spacing: 8) {
                    TextField("203.0.113.7", text: $address).textFieldStyle(.roundedBorder).frame(width: 220).onSubmit(save).accessibilityLabel("Address of the server")
                    Button("Save") { save() }.buttonStyle(QuietButton()).disabled(address.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                if isWrong { Text("This is not an address. It looks like 203.0.113.7 or vpn.example.com.").foregroundStyle(Theme.red) }
            }
            Button("Cancel") { isRemoving = true }.buttonStyle(QuietButton())
        }
        .padding(16).card()
        .confirmationDialog("Forget this server?", isPresented: $isRemoving) { Button("Forget it", role: .destructive) { vpn.remove() } } message: {
            Text("Its keys are deleted from this Mac. If you have already created the server with this script, you will need a new one.")
        }
    }

    private func save() { isWrong = !vpn.set(address: address) }

    /// The script holds secret keys, so it stays on this Mac, and clipboard managers are asked not to store it.
    private func copy(_ script: String) {
        let board = NSPasteboard.general
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(script, forType: .string)
        board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        isCopied = true
    }

    private func step(_ number: Int, _ title: String, _ text: String, @ViewBuilder _ more: () -> some View) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("\(number)").font(.system(size: 13, weight: .semibold)).foregroundStyle(Theme.accent).frame(width: 14)
            VStack(alignment: .leading, spacing: 6) {
                Text(title).fontWeight(.semibold)
                Text(text).foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                more()
            }
        }
    }
}

// MARK: On and off

struct MainVPNCard: View {
    @EnvironmentObject private var vpn: VPNModel
    let saved: SavedVPN

    var body: some View {
        HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    if vpn.state.isBusy, !vpn.state.isOn { ProgressView().controlSize(.small) }
                    else { Image(systemName: vpn.state.isOn ? "lock.fill" : "lock.open").foregroundStyle(vpn.state.isOn ? Theme.green : Theme.quiet) }
                    Text(title)
                }
                .font(.system(size: 22, weight: .bold))
                Text(text).foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                if vpn.state.isOn { traffic.padding(.top, 6) }
            }
            .accessibilityElement(children: .combine)
            Spacer(minLength: 0)
            if vpn.state.isBusy { Button("Switch off") { vpn.switchOff() }.buttonStyle(QuietButton()).disabled(vpn.state == .stopping) }
            else { Button("Switch on") { vpn.switchOn() }.buttonStyle(MainButton()) }
        }
        .padding(16).card()
    }

    private var title: String {
        switch vpn.state {
        case .off, .failed: return "Off"
        case .lookingForServer: return "Looking for the server…"
        case .waitingForPassword: return "Waiting for your password…"
        case .on: return "On"
        case .stopping: return "Switching off…"
        }
    }

    private var text: String {
        switch vpn.state {
        case .waitingForPassword: return "macOS asks for it, because a VPN changes where this Mac's traffic goes. Mac Checkup never sees it."
        case .on where !vpn.traffic.isAnswering && vpn.traffic.secondsWithoutAnswer > 0:
            return "The server has not answered for \(Int(vpn.traffic.secondsWithoutAnswer)) seconds." + (saved.blocksLeaks ? " Until it does, nothing leaves this Mac unprotected." : "")
        default: return name
        }
    }

    private var name: String {
        switch saved.kind {
        case .file(let config, let name): return "\(name) (\(config.host))"
        case .own(let server): return "Your own server (\(server.host))"
        }
    }

    private var traffic: some View {
        TimelineView(.periodic(from: .now, by: 1)) { now in
            HStack(spacing: 16) {
                Text("↓ \(size(vpn.traffic.bytesIn))").accessibilityLabel("received \(size(vpn.traffic.bytesIn))")
                Text("↑ \(size(vpn.traffic.bytesOut))").accessibilityLabel("sent \(size(vpn.traffic.bytesOut))")
                if let start = vpn.onSince { Text(Duration.seconds(max(0, now.date.timeIntervalSince(start))).formatted(.time(pattern: .hourMinuteSecond))) }
            }
            .monospacedDigit()
        }
    }
    private func size(_ bytes: Int64) -> String { ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file) }
}

/// What was tested, not what is hoped for.
struct ProofCard: View {
    @EnvironmentObject private var vpn: VPNModel
    let blocksLeaks: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Tested just now").fontWeight(.semibold)
            if let proof = vpn.proof {
                row(proof.isUsed, "All traffic goes through the VPN", "Some traffic does not go through the VPN")
                row(proof.namesWork, "Websites can be found", "Website names cannot be looked up. Try switching the VPN off and on again")
                row(proof.namesStayInside, "Nobody outside sees which websites you look up", "The network you are on can see which websites you look up")
                if blocksLeaks { row(proof.isTight, "Nothing gets around the VPN", "Something can get around the VPN") }
                else { row(nil, "Leak protection is off, so apps can go around the VPN", "") }
            } else { ProgressView().controlSize(.small) }
            HStack(spacing: 8) {
                Button(vpn.isAskingWebsite ? "Asking…" : "How do websites see me?") { vpn.askWebsite() }.buttonStyle(QuietButton()).disabled(vpn.isAskingWebsite)
                    .help("Asks cloudflare.com which address it sees")
                if let seen = vpn.seenAs { Text(seen).textSelection(.enabled) }
            }
            .padding(.top, 4)
        }
        .padding(16).card()
    }

    private func row(_ isTrue: Bool?, _ good: String, _ bad: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            let color = isTrue == nil ? Theme.quiet : isTrue! ? Theme.green : Theme.red
            Image(systemName: isTrue == nil ? "info.circle.fill" : isTrue! ? "checkmark.circle.fill" : "xmark.octagon.fill").foregroundStyle(color)
            Text(isTrue == false ? bad : good)
        }
        .accessibilityElement(children: .combine)
    }
}

struct RepairCard: View {
    @EnvironmentObject private var vpn: VPNModel

    var body: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("The internet may still be blocked").fontWeight(.semibold)
                Text("The VPN ended without tidying up. Repairing removes its rules from macOS's firewall. A restart of the Mac does the same.")
                    .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button(vpn.isRepairing ? "Repairing…" : "Repair") { vpn.repair() }.buttonStyle(MainButton()).disabled(vpn.isRepairing)
        }
        .padding(16).card()
    }
}

// MARK: Settings

struct VPNSettings: View {
    @EnvironmentObject private var vpn: VPNModel
    let saved: SavedVPN
    @State private var isRemoving = false
    @State private var device: Int?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SwitchRow("Leak protection", "Blocks everything that tries to get around the VPN. Devices in your home, such as printers, stay reachable." + (vpn.state.isBusy ? " You can change this while the VPN is off." : ""),
                      isOn: Binding(get: { vpn.blocksLeaks }, set: { vpn.blocksLeaks = $0 }))
                .disabled(vpn.state.isBusy)
            if let server = saved.own {
                Rectangle().fill(Theme.line).frame(height: 1)
                VStack(alignment: .leading, spacing: 8) {
                    Text("Your other devices").fontWeight(.semibold)
                    Text("Install the WireGuard app on a phone or another computer and scan a code. Every device needs its own.").foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        ForEach(1..<server.devices.count, id: \.self) { number in Button("Device \(number + 1)…") { device = number }.buttonStyle(QuietButton()) }
                    }
                }
            }
            Rectangle().fill(Theme.line).frame(height: 1)
            HStack(spacing: 8) {
                if saved.own != nil { Button("Change address…") { vpn.editAddress() }.buttonStyle(QuietButton()) }
                Button("Remove this VPN…") { isRemoving = true }.buttonStyle(QuietButton())
            }
            .disabled(vpn.state.isBusy)
        }
        .padding(16).card()
        .confirmationDialog("Remove this VPN?", isPresented: $isRemoving) { Button("Remove", role: .destructive) { vpn.remove() } } message: {
            Text("Its keys are deleted from this Mac." + (saved.own == nil ? "" : " Your server keeps running until you delete it at the hosting company."))
        }
        .sheet(isPresented: Binding(get: { device != nil }, set: { if !$0 { device = nil } })) {
            if let device, let server = saved.own { DeviceSheet(number: device, config: server.devices[device]) { self.device = nil } }
        }
    }
}

struct DeviceSheet: View {
    let number: Int, config: TunnelConfig, close: () -> Void
    @State private var isSaving = false

    var body: some View {
        VStack(spacing: 14) {
            Text("Device \(number + 1)").font(.system(size: 15, weight: .semibold))
            if let code = Self.code(config.text) { Image(nsImage: code).interpolation(.none).resizable().frame(width: 260, height: 260).padding(10).background(.white).accessibilityLabel("Code for device \(number + 1)") }
            Text("In the WireGuard app, tap the plus sign and choose “Create from QR code”. Use this code for one device only, and do not let anybody else see it.")
                .foregroundStyle(Theme.quiet).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button("Save as a file…") { isSaving = true }.buttonStyle(QuietButton())
                Button("Done", action: close).buttonStyle(MainButton()).keyboardShortcut(.defaultAction)
            }
        }
        .padding(24).frame(width: 380).background(Theme.background).foregroundStyle(Theme.text).font(.system(size: 13)).fontDesign(.rounded)
        .fileExporter(isPresented: $isSaving, document: TextDocument(text: config.text), contentType: .init(filenameExtension: "conf") ?? .plainText, defaultFilename: "vpn-device-\(number + 1).conf") { _ in }
    }

    static func code(_ text: String) -> NSImage? {
        let maker = CIFilter.qrCodeGenerator()
        (maker.message, maker.correctionLevel) = (Data(text.utf8), "M")
        guard let picture = maker.outputImage, let image = CIContext().createCGImage(picture, from: picture.extent) else { return nil }
        return NSImage(cgImage: image, size: picture.extent.size)
    }
}

struct TextDocument: FileDocument {
    static let readableContentTypes = [UTType.plainText]
    static let writableContentTypes = [UTType(filenameExtension: "conf") ?? .plainText, .plainText]
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws { text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self) }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: Data(text.utf8)) }
}
