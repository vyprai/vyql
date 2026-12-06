package treesitter_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vyprai/vyql/internal/extract/frontend/treesitter"
	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/usg"
)

// The shapes below are the store-then-read pairs a terminal emulator splits across two entry
// points it registers in a dispatch table: an escape sequence handler stores what the host
// sent into a stored property, and a handler reached later — not by a call from the first,
// but by the same table — reads the property back and echoes it to the reply channel.
// Neither function ever calls the other, so the only edge that can join them is the class's
// own storage.
//
// Two spellings of that storage, both taken from SwiftTerm's own code (Terminal.swift at
// a94e6b24^): a property declared WITH an initializer is bound by the class body, so the bare
// name resolves to that binding from every method; a property declared WITHOUT one has no
// class-scope binding, so the bare name and every `self.`-spelled access share the class's
// receiver slot instead.

// lowerSwiftFile extracts and lowers one Swift module, so a test can ask what a value in it
// can reach.
func lowerSwiftFile(t *testing.T, src string) usg.Store {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "Terminal.swift")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := treesitter.ExtractSwift([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// swiftReachesArg reports whether the parameter of one named function reaches the argument
// of a call to another, by callee path.
func swiftReachesArg(t *testing.T, g usg.Store, fn, param, calleePath string, arg int) bool {
	t.Helper()
	src := paramOf(g, fn, param)
	if src == "" {
		t.Fatalf("%s.%s never lowered to a parameter node", fn, param)
	}
	dst := callArgOf(g, calleePath, arg)
	if dst == "" {
		t.Fatalf("no call to %s lowered an argument in slot %d", calleePath, arg)
	}
	return reaches(t, g, src, dst)
}

// A stored property written by one method and read by another method of the same class: the
// title an OSC handler parked (Terminal.swift:4936 `terminalTitle = text`, a property
// declared `var terminalTitle: String = ""` at 4929), read back bare by the CSI 21 handler
// that answers the host.
func TestSwiftStoredPropertyWrittenInOneMethodReachesTheMethodThatReadsIt(t *testing.T) {
	g := lowerSwiftFile(t, `import Foundation

public class Terminal {
    var terminalTitle: String = ""

    public func setTitle (text: String)
    {
        terminalTitle = text
        tdel?.setTerminalTitle(source: self, title: text)
    }

    func cmdWindowOptions (_ pars: [Int])
    {
        let tt = terminalTitle.replacingOccurrences(of: "\\", with: "")
        sendResponse("l\(tt)")
    }

    public func sendResponse (_ text: String)
    {
        tdel?.send(source: self, data: text)
    }
}
`)
	if !swiftReachesArg(t, g, "setTitle", "text", "tdel.send.source.data", 1) {
		t.Fatal("a title one method stored on a stored property did not reach the reply another method of the same class writes")
	}
}

// The same store-then-read over a property declared with no initializer, the form the nested
// DCS handler class uses (Terminal.swift:664 `var data: [UInt8]`, `data = []` in init): the
// payload sink spells the member `self.data.append(x)`, the reply reads it bare.
func TestSwiftStoredPropertyAppendedThroughSelfReachesTheMethodThatReadsIt(t *testing.T) {
	g := lowerSwiftFile(t, `import Foundation

public class DECRQSS {
    var data: [UInt8]

    public init (terminal: Terminal)
    {
        data = []
    }

    func put (data : ArraySlice<UInt8>)
    {
        for x in data {
            self.data.append(x)
        }
    }

    func unhook ()
    {
        let newData = String (bytes: data, encoding: .ascii)
        writeBack(newData!)
    }
}
`)
	if !swiftReachesArg(t, g, "put", "data", "writeBack", 0) {
		t.Fatal("bytes one method appended to a stored property did not reach the reply another method of the same class writes")
	}
}

// A store spelled through the receiver (`self.property = value`) on the same uninitialized
// property: the member write is a store, not a dropped expression, so the method that reads
// the property back bare sees it.
func TestSwiftSelfPropertyStoreReachesTheMethodThatReadsIt(t *testing.T) {
	g := lowerSwiftFile(t, `import Foundation

public class Terminal {
    var pendingTitle: String

    public init ()
    {
        pendingTitle = ""
    }

    public func setTitle (text: String)
    {
        self.pendingTitle = text
    }

    func cmdWindowOptions (_ pars: [Int])
    {
        sendResponse(pendingTitle)
    }

    public func sendResponse (_ text: String)
    {
        tdel?.send(source: self, data: text)
    }
}
`)
	if !swiftReachesArg(t, g, "setTitle", "text", "tdel.send.source.data", 1) {
		t.Fatal("a value stored through `self.property = v` did not reach the method that reads the property back")
	}
}

// The same title pair with the property declared AFTER both methods — the real file's own
// order (Terminal.swift declares `terminalTitle` at 4929, long after `cmdWindowOptions` at
// 2618 reads it): the property's storage must be bound before any method body lowers,
// wherever the declaration sits, or the methods would disagree about which slot the bare
// name means.
func TestSwiftStoredPropertyDeclaredAfterTheMethodsStillJoins(t *testing.T) {
	g := lowerSwiftFile(t, `import Foundation

public class Terminal {
    public func setTitle (text: String)
    {
        terminalTitle = text
    }

    func cmdWindowOptions (_ pars: [Int])
    {
        let tt = terminalTitle.replacingOccurrences(of: "\\", with: "")
        sendResponse("l\(tt)")
    }

    public func sendResponse (_ text: String)
    {
        tdel?.send(source: self, data: text)
    }

    var terminalTitle: String = ""
}
`)
	if !swiftReachesArg(t, g, "setTitle", "text", "tdel.send.source.data", 1) {
		t.Fatal("a stored property declared after the methods that spell it did not join them")
	}
}

// The precision half: sharing the class's storage across its methods must not make every
// property of it one slot. Same program as the title case, with the reply reading a
// different property.
func TestSwiftSiblingStoredPropertyStaysCleanAcrossMethods(t *testing.T) {
	g := lowerSwiftFile(t, `import Foundation

public class Terminal {
    var terminalTitle: String = ""
    var iconTitle: String = ""

    public func setTitle (text: String)
    {
        terminalTitle = text
    }

    func cmdWindowOptions (_ pars: [Int])
    {
        let it = iconTitle.replacingOccurrences(of: "\\", with: "")
        sendResponse("L\(it)")
    }

    public func sendResponse (_ text: String)
    {
        tdel?.send(source: self, data: text)
    }
}
`)
	if swiftReachesArg(t, g, "setTitle", "text", "tdel.send.source.data", 1) {
		t.Fatal("a read of a DIFFERENT stored property of the same class saw the written property's slot")
	}
}

// A local of the reading method must not pick up the member's slot either: the join is on
// the class's storage, not on the name.
func TestSwiftLocalShadowingNothingStaysClean(t *testing.T) {
	g := lowerSwiftFile(t, `import Foundation

public class Terminal {
    var terminalTitle: String = ""

    public func setTitle (text: String)
    {
        terminalTitle = text
    }

    func elsewhere (_ input: String)
    {
        let reply = "ok"
        sendResponse(reply)
    }

    public func sendResponse (_ text: String)
    {
        tdel?.send(source: self, data: text)
    }
}
`)
	if swiftReachesArg(t, g, "setTitle", "text", "tdel.send.source.data", 1) {
		t.Fatal("a constant the reading method built itself saw a stored property's slot")
	}
}

// The store and the read in methods an extension declares, the spelling Swift code often
// splits a class's behaviour across: the extension is a second declaration of the same
// class, so its methods share the class's storage with the ones in the primary declaration.
func TestSwiftExtensionMethodsShareTheClassStorage(t *testing.T) {
	g := lowerSwiftFile(t, `import Foundation

public class Terminal {
    var terminalTitle: String = ""
}

extension Terminal {
    public func setTitle (text: String)
    {
        terminalTitle = text
    }
}

extension Terminal {
    func cmdWindowOptions (_ pars: [Int])
    {
        sendResponse(terminalTitle)
    }

    public func sendResponse (_ text: String)
    {
        tdel?.send(source: self, data: text)
    }
}
`)
	if !swiftReachesArg(t, g, "setTitle", "text", "tdel.send.source.data", 1) {
		t.Fatal("a title an extension's method stored did not reach the reply another extension of the same class writes")
	}
}

// Two classes that happen to declare a property of the same name keep separate storage:
// the join is the class's own, not the member name's.
func TestSwiftSameMemberNameInTwoClassesStaysSeparate(t *testing.T) {
	g := lowerSwiftFile(t, `import Foundation

public class Terminal {
    var title: String = ""

    public func setTitle (text: String)
    {
        title = text
    }
}

public class Screen {
    var title: String = ""

    public func report (_ text: String)
    {
        title = text
    }
}
`)
	src := paramOf(g, "setTitle", "text")
	dst := paramOf(g, "report", "text")
	if src == "" || dst == "" {
		t.Fatal("both parameters never lowered")
	}
	if reaches(t, g, src, dst) {
		t.Fatal("a stored property of one class leaked into another class's same-named property")
	}
}
