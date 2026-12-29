import Foundation

/// The rules used by the sweep: Apple's list of known viruses, read from this Mac,
/// and a few of our own that recognise common tricks in scripts.
public enum VirusRules {
    /// macOS keeps the list in one of these places. The first is the newer one.
    private static let bundles = ["/var/protected/xprotect/XProtect.bundle", "/Library/Apple/System/Library/CoreServices/XProtect.bundle"]
    private static var bundle: String? { bundles.first { FileManager.default.isReadableFile(atPath: $0 + "/Contents/Resources/XProtect.yara") } }

    /// Apple sends new rules every few weeks, so they are read again when the file has changed.
    public static var apple: [RuleBook] {
        lock.withLock {
            let date = appleUpdated
            if let loaded, loaded.date == date { return loaded.books }
            let books = ["XProtect.yara", "XPScripts.yr"].compactMap { file in
                bundle.flatMap { try? String(contentsOfFile: $0 + "/Contents/Resources/" + file, encoding: .utf8) }.map(RuleBook.init)
            }
            loaded = (date, books)
            return books
        }
    }
    private static let lock = NSLock()
    nonisolated(unsafe) private static var loaded: (date: Date?, books: [RuleBook])?

    private static var info: NSDictionary? { bundle.flatMap { NSDictionary(contentsOfFile: $0 + "/Contents/Info.plist") } }
    public static var appleVersion: String? { info?["CFBundleShortVersionString"] as? String }
    public static var appleUpdated: Date? {
        bundle.flatMap { try? FileManager.default.attributesOfItem(atPath: $0 + "/Contents/Info.plist")[.modificationDate] as? Date }
    }

    /// Rules that somebody added by hand: every .yar file in this folder. Read again for each sweep.
    public static let ownFolder = NSHomeDirectory() + "/Library/Application Support/Mac Checkup/Rules"
    static func own(in folder: String = ownFolder) -> [RuleBook] {
        let files = ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).filter { $0.hasSuffix(".yar") || $0.hasSuffix(".yara") }.sorted()
        return files.compactMap { try? String(contentsOfFile: folder + "/" + $0, encoding: .utf8) }.map(RuleBook.init)
    }

    // The rules below are applied to what Script.commands returns, where there is never more than one space.
    // The words ($word1...) are asked first, because plain words are found much faster than patterns.
    // Every repetition has a limit: without one, somebody could build a file that keeps the search busy for hours.
    private static let quote = #"[\\"']{0,3}"#
    /// A folder where every program may leave files
    private static let temporary = quote + #"((\/private)?\/(var\/)?tmp|\/Users\/Shared|\$\{?TMPDIR\}?)\/"#
    /// "… | sudo bash": the text that arrives is run as commands. But "… | python3 -c 'code'" only reads it.
    private static let runsIt = #"\| ?((sudo|env|nohup|exec|command|\/usr\/bin\/env) (-[A-Za-z]{1,9} ){0,3}){0,2}([A-Za-z_]{1,40}=[^ |;\n]{0,80} ){0,3}(\/[a-z\/]{1,30}\/)?((ba|z|da|k)?sh\b|(osascript|python[0-9.]{0,5}|perl|ruby)( -l JavaScript| -[uBEsSI]{1,6})?( ?[0-9]?["'`);&|\n>\\]| -[^A-Za-z-]|$))"#
    private static let runsTemporary = #"(chmod (-[A-Za-z]{1,9} )?([ugoa]{0,4}\+[rwx]{0,2}x|0?[1357][0-7]{2})|sh|osascript|python[0-9.]{0,5}|nohup|source) (-[a-z]{1,9} ){0,2}"# + temporary
    private static let unscrambles = #"(base64 (-[a-z]{1,9} ){0,2}(-[a-z]{0,9}[dD]|--decode)|xxd -[a-z]{0,9}r|openssl [^\n|]{0,120} -d\b)"#

    /// Tricks that password-stealing scripts for the Mac rely on, taken from published reports about them.
    /// A match means "read this before you run it", not "this is a virus", so these are reported more gently.
    public static let tricks = book(#"""
    rule asks_for_password {
        meta: why = "Shows its own password box and then uses the password"
        strings:
            $box1 = "display¦ dialog" nocase
            $box2 = "syso¦dlog"
            $box3 = "display¦Dialog"
            $hidden1 = "hidden¦ answer" nocase
            $hidden2 = "ht¦xt"
            $hidden3 = "hidden¦Answer"
            $try1 = "auth¦only" nocase
            $try2 = "sud¦o -S"
            $try3 = "unlock-¦keychain"
        condition: any of ($box*) and any of ($hidden*) and any of ($try*)
    }
    rule asks_and_sends {
        meta: why = "Shows its own password box and sends something away"
        strings:
            $box1 = "display¦ dialog" nocase
            $box2 = "syso¦dlog"
            $box3 = "display¦Dialog"
            $hidden1 = "hidden¦ answer" nocase
            $hidden2 = "ht¦xt"
            $hidden3 = "hidden¦Answer"
            $send = /curl [^\n]{0,300}(-F|--form|--data|-d |-T|--upload-file|-X ?POST)/
        condition: any of ($box*) and any of ($hidden*) and $send
    }
    rule packs_and_sends {
        meta: why = "Packs files together and sends them away"
        strings:
            $word = "curl "
            $pack = /(\bditto -[a-z -]{0,40}c|\bzip -|\btar -?[a-z]{0,9}c)/
            $send = /curl [^\n]{0,300}(@|-T |--upload-file )\#(temporary)/
        condition: $word and $send and $pack
    }
    rule hides_its_window {
        meta: why = "Hides or closes the Terminal window, so that you do not see what it does"
        strings:
            $word = "Terminal" nocase
            $a = /tell application [\\"' ]{0,4}Terminal[\\"' ]{0,4}(to |\n ?)?(close|set (the )?visible)/ nocase
            $b = /(killall|pkill)( -[A-Za-z0-9]{1,9}){0,4} \#(quote)Terminal\#(quote) ?(;|&|\||\n|$)/
            $c = /set (the )?visible of [^\n]{0,60}Terminal[\\"' ]{0,4}to false/ nocase
        condition: $word and ($a or $b or $c)
    }
    rule downloads_and_runs {
        meta: why = "Downloads something and runs it straight away"
        strings:
            $word1 = "curl "
            $word2 = "wget "
            $a = /(curl|wget) [^\n]{0,400}?[^\n|]\#(runsIt)/
            $b = /sh (-[a-z]{1,9} ){0,3}-[a-z]{0,9}c \#(quote)(\$\(|`) ?(curl|wget) /
            $c = /((sh|source|eval|osascript|python[0-9.]{0,5}) (-[a-z]{1,9} ){0,3}(<<< ?)?\#(quote)(<|\$|=)\(|\. (<|=)\() ?(curl|wget) /
            $d = /(sh|source|eval|osascript) (-[a-z]{1,9} ){0,3}\#(quote)`(curl|wget) /
            // x=$(curl …); eval "$x"
            $e = /=\#(quote)(\$\(|`) ?(curl|wget) [^\n]{0,200}(\n[^\n]{0,60})?((\beval|sh -[a-z]{0,9}c|osascript -e) \#(quote)\$[A-Za-z_{]|[^|]\| ?(ba|z|da|k)?sh\b)/
            $load = /(curl|wget) [^\n]{0,300}(-[A-Za-z]{0,9}[oO]|--output|--output-document=?|>) ?\#(temporary)/
            $open = /\#(runsTemporary)/
            // "Install it with: curl … | sh" is a hint for people. After a colon, the shell never runs it.
            $hint = /: (curl|wget) [^\n]{0,400}?[^\n|]\#(runsIt)/
        condition: any of ($word*) and (#a > #hint or $b or $c or $d or $e or ($load and $open))
    }
    rule hides_its_commands {
        meta: why = "Runs commands that were scrambled so you cannot read them"
        strings:
            $word1 = "base64"
            $word2 = "openssl "
            $word3 = "xxd "
            $word4 = "gunzip"
            $word5 = "gzip "
            $word6 = "zcat"
            $word7 = "b64decode"
            $word8 = "unhexlify"
            $word9 = "exec("
            $word10 = "eval("
            $word11 = "Function("
            $word12 = /\| ?(rev|tr) /
            $a = /(\#(unscrambles)|openssl [^\n|]{0,120} -a\b|gunzip|gzip -[a-z]{0,9}d|zcat|\| ?rev\b|\| ?tr ["'][^\n|]{1,80}|decode_base64|b64decode|unhexlify)[^\n;]{0,200}?\#(runsIt)/
            $b = /\b(eval|(ba|z|da|k)?sh( -[a-z]{1,9}){0,5}( ?<<<)?|source|osascript( -[a-z]{1,9}){0,3}) \#(quote)(\$\(|<\(|`)[^\n)]{0,400}(\#(unscrambles)|\| ?rev\b)/
            $c = /\b(exec|eval)\( ?(compile\( ?)?(__import__\( ?["'](base64|zlib|marshal|codecs|binascii|gzip|lzma|bz2)|(base64|zlib|marshal|codecs|binascii|gzip|lzma|bz2)\.|(bytes|bytearray)\.fromhex)/
            $d = /\b(eval|Function)\( ?(atob|unescape|Buffer\.from)\(/
            $file = /\#(unscrambles)[^\n]{0,200}(>|-o|-out) ?\#(temporary)/
            $start = /\#(runsTemporary)/
        condition: any of ($word*) and ($a or $b or $c or $d or ($file and $start))
    }
    rule hides_its_text {
        meta: why = "Is written so that nobody can read what it does"
        strings:
            $word1 = "character" nocase
            $word2 = "string id" nocase
            $word3 = "chr("
            $word4 = "fromCharCode"
            $word5 = "bytes("
            $word6 = "bytearray("
            $a = /(character id|ascii character) [({]?[0-9]/ nocase
            $b = /\bchr\( ?(0x)?[0-9a-f]{2,3} ?\)/
            $c = /fromCharCode\(( ?[0-9]{2,3} ?,){25}/
            // A long list of numbers that is turned into letters, which are then run
            $list = /[\[{(]([ \n]{0,3}[0-9]{1,4} ?,){40}/
            $letters = /(character|string) id|ascii character|fromCharCode|\bchr\(|\b(bytes|bytearray)\(/ nocase
            $run = /run script|do shell script|\b(exec|eval)\(|\| ?(ba|z)?sh\b/ nocase
        condition: any of ($word*) and (#a > 25 or #b > 25 or $c or all of ($letters, $run, $list))
    }
    rule hides_a_program {
        meta: why = "Carries a program that is hidden in its text"
        strings: $a = "\#(Script.hiddenProgram)"
        condition: $a
    }
    rule removes_download_warning {
        meta: why = "Removes the mark that makes macOS check downloaded files"
        strings:
            $word = "xattr "
            $a = /xattr (-[a-z]{1,9} ){0,3}-[a-z]{0,9}[dw][a-z]{0,9} (-[a-z]{1,9} ){0,3}\#(quote)com\.apple\.quarantine/
            $b = /xattr (-[a-z]{1,9} ){0,3}-[a-z]{0,9}c[a-z]{0,9} (-[a-z]{1,9} ){0,3}\#(quote)[\/~$.A-Za-z0-9]/
        condition: $word and ($a or $b)
    }
    rule collects_browser_logins {
        meta: why = "Gathers saved passwords or cookies from your browser and sends them away"
        strings:
            $store1 = "Login¦ Data"
            $store2 = "Local Extens¦ion Settings"
            $store3 = "login.k¦eychain"
            $store4 = "Cookies.bi¦narycookies"
            $store5 = "key¦4.db"
            $store6 = "walle¦t.dat"
            $store7 = "exodus¦.wallet"
            $store8 = "Elec¦trum/wallets"
            $store9 = "security dump-¦keychain"
            $ask = "find-generic-¦password"
            $store10 = /find-generic-¦password -[a-z]{1,9} ["']?(Chrome|Chromium|Brave|Microsoft Edge|Opera|Vivaldi|Arc)\b/
            $send1 = "requests.post("
            $send2 = "urlopen("
            $send3 = "http.client"
            $curl = /curl [^\n]{0,300}(-F|--form|--data|-d |-T|--upload-file|-X ?POST)/
        condition: (any of ($store1, $store2, $store3, $store4, $store5, $store6, $store7, $store8, $store9) or ($ask and $store10)) and (any of ($send*) or $curl)
    }
    rule watches_your_screen {
        meta: why = "Takes pictures of your screen and sends them away"
        strings:
            $word = "screen¦capture "
            $look = /screen¦capture -[a-zA-Z]{0,9}[xC]/
            $send = /curl [^\n]{0,300}(-F|--form|--data|-T|--upload-file|-X ?POST)/
        condition: $word and $look and $send
    }
    rule gives_away_control {
        meta: why = "Lets somebody else control this Mac over the internet"
        strings:
            $word1 = "/dev/tcp/"
            $word2 = "/dev/udp/"
            $word3 = "nc "
            $word4 = "ncat "
            $word5 = "socket" nocase
            $word6 = "-setremotelogin"
            $word7 = "/kickstart "
            $word8 = "ztcp "
            $word9 = "socat "
            $a = /\/dev\/(tcp|udp)\/[^\n\/ ]{3,80}\/[0-9$]/
            $b = /\bnc(at)? [^\n;|]{0,80}-e ["']?\/bin\//
            $c = /\| ?(\/bin\/)?(ba|z)?sh -i[^\n]{0,40}\| ?nc /
            $d = /os\.dup2\( ?\w{1,40}\.fileno\(\) ?, ?([012] ?\)|\w{1,40} ?\) ?for )|\bpty\.spawn\( ?\[?["']\/bin\/|open\( ?STDIN ?, ?["'][<>]{1,2}&/
            $e = /systemsetup -setremotelogin on\b|\/kickstart [^\n]{0,120}-activate\b/
            $f = /\bztcp (-[a-z]{1,9} ){0,3}["']?[A-Za-z0-9$][^\n;|& ]{2,80} ["']?[0-9$]/
            $g = /\bsocat [^\n]{0,200}\b(exec|system):/ nocase
            // Many programs ask themselves whether one of their own ports is open.
            $self = /\/dev\/(tcp|udp)\/(127\.[0-9.]{3,11}|localhost)\/[0-9$]/
        condition: any of ($word*) and (#a > #self or $b or $c or ($word5 and $d) or $e or $f or $g)
    }
    rule weakens_macos {
        meta: why = "Switches off a protection of macOS"
        strings:
            $word1 = "spctl "
            $word2 = "csrutil "
            $word3 = "LSQuarantine"
            $word4 = "launchctl "
            $word5 = "pkill "
            $word6 = "killall "
            $word7 = "tccutil "
            $word8 = "add-trusted-cert"
            $a = /spctl (--)?(master|global)-disable/
            $b = /csrutil (authenticated-root )?disable/
            $c = /LSQuarantine (-bool(ean)? )?["']?(NO|no|false|0)\b/
            $d = /launchctl (unload|bootout|disable|remove)[^\n]{0,80}(XProtect|MRT|com\.apple\.syspolicy|malwarebytes|objective-see)/ nocase
            $e = /(pkill|killall) [^\n]{0,30}(XProtect|Malwarebytes|LuLu|BlockBlock|KnockKnock|Little Snitch)/ nocase
            $f = /tccutil reset [A-Za-z]{1,40}["']? ?(\n|;|&|\||$)/
            $g = /security add-trusted-cert [^\n]{0,80}trust(Root|AsRoot)\b/
        condition: any of ($word*) and ($a or $b or $c or $d or $e or $f or $g)
    }
    rule avoids_labs {
        meta: why = "Checks whether an expert is examining it"
        strings:
            $ask = "system_¦profiler"
            $lab1 = "QE¦MU"
            $lab2 = "VMw¦are"
            $lab3 = "Virtu¦alBox"
            $lab4 = "Virtual¦ Machine"
            $lab5 = "Para¦llels"
        condition: $ask and 2 of ($lab*)
    }
    rule installs_hidden_program {
        meta: why = "Installs a hidden program that starts by itself"
        strings:
            $place1 = "Library/LaunchAgents/"
            $place2 = "Library/LaunchDaemons/"
            $load = /launchctl (load|bootstrap|start)/
            $hidden = /chmod (\+x|[0-7]{3,4}) ["']?(\/Users\/Shared|(\/private)?\/tmp|\$HOME|\$\{HOME\}|~|\/Users\/[^\/\n]{1,40})\/\.[A-Za-z0-9_-]{1,60}["']?(\s|;|&|$)/
        condition: any of ($place*) and $load and $hidden
    }
    rule digs_for_money {
        meta: why = "Uses this Mac to dig for cryptocurrency"
        strings:
            $a1 = "strat¦um+tcp://"
            $a2 = "strat¦um+ssl://"
            $a3 = "strat¦um+tls://"
            $b1 = "xm¦rig" nocase
            $b2 = "donate¦-level"
        condition: any of ($a*) or all of ($b*)
    }
    rule deletes_everything {
        meta: why = "Deletes your whole home folder or drive"
        strings:
            $word = "rm -"
            $a = /\brm (-[a-zA-Z-]{1,30} ){1,6}["']?(\/|~|\/Users|\$HOME|\$\{HOME\})["']?\/?\*?["']?( [^\n\/]{0,40})?(\n|;|&|\||$)/
        condition: $word and $a
    }
    """#)

    /// Macros are harmless as long as they wait to be started, or only work on their own document.
    static let macroTricks = book(#"""
    rule macro_runs_programs {
        meta: why = "Contains a macro that starts programs or loads something as soon as you open it"
        strings:
            $start = /\b(Auto_?(Open|Exec|New|Close)|(Document|Workbook|Presentation)_?(Open|New|Activate|BeforeClose|Close))\b/ nocase
            $run = /\b(MacScript|AppleScriptTask|ShellExecute[AW]?|URLDownloadToFile[AW]?|WScript\.Shell|XMLHTTP|WinHttpRequest|powershell|osascript|curl|popen|execv?p?|system) {0,9}[("' ]|\bShell {0,9}[("]/ nocase
        condition: all of them
    }
    """#)

    /// The same for programs. Only used for programs without a known maker, because honest browsers and
    /// password managers contain some of these words too.
    public static let programTricks = book(#"""
    rule program_asks_for_password {
        meta: why = "Shows its own password box and then uses the password"
        strings:
            $box = "display¦ dialog" nocase
            $hidden = "hidden¦ answer" nocase
            $try1 = "auth¦only"
            $try2 = "sud¦o -S"
            $try3 = "unlock-¦keychain"
        condition: $box and $hidden and any of ($try*)
    }
    rule program_collects_logins {
        meta: why = "Looks for saved passwords and for digital wallets"
        strings:
            $store1 = "Login¦ Data"
            $store2 = "Web ¦Data"
            $store3 = "Cookies.bi¦narycookies"
            $store4 = "cookies¦.sqlite"
            $store5 = "login¦s.json"
            $store6 = "login.k¦eychain-db"
            $store7 = "Local Extens¦ion Settings"
            $store8 = "Safe S¦torage"
            $store9 = "find-gener¦ic-password"
            $wallet1 = "Elec¦trum" nocase
            $wallet2 = "exodus¦.wallet" nocase
            $wallet3 = "Coi¦nomi" nocase
            $wallet4 = "Ledge¦r Live" nocase
            $wallet5 = "nkbihfbeogaeaoeh¦lefnkodbefgpgknn"
            $wallet6 = "walle¦t.dat"
            $wallet7 = "atomic/Loc¦al Storage"
            $wallet8 = "Trezor¦ Suite" nocase
        condition: 2 of ($store*) and any of ($wallet*)
    }
    rule program_avoids_labs {
        meta: why = "Checks whether an expert is examining it"
        strings:
            $ask = "system_¦profiler"
            $lab1 = "QE¦MU"
            $lab2 = "VMw¦are"
            $lab3 = "Virtu¦alBox"
            $lab4 = "Virtual¦ Machine"
            $act1 = "osascript"
            $act2 = "/bin/zsh -c"
            $act3 = "/bin/bash -c"
            $act4 = "curl "
        condition: $ask and 2 of ($lab*) and any of ($act*)
    }
    rule program_digs_for_money {
        meta: why = "Uses this Mac to dig for cryptocurrency"
        strings:
            $a = "strat¦um+tcp://"
            $b = "strat¦um+ssl://"
            $c1 = "ran¦domx" nocase
            $c2 = "donate¦-level"
        condition: $a or $b or all of ($c*)
    }
    rule program_gives_away_control {
        meta: why = "Contains a known tool for controlling other computers"
        strings:
            $a = "github.com/bi¦shopfox/sliver"
            $b = "sliv¦erpb."
            $c = "github.com/¦MythicAgents"
            $d = "github.com/N¦e0nd0g/merlin"
            $e = "Evi¦lOSX"
            $f = "/dev/¦tcp/%s"
        condition: any of them
    }
    """#)

    /// The rules contain the very words that thieves use. The ¦ keeps those words out of this program itself, so that
    /// no virus scanner takes Mac Checkup for one of them. It is removed here, before the rules are used.
    private static func book(_ text: String) -> RuleBook { RuleBook(text.replacingOccurrences(of: "¦", with: "")) }
}
