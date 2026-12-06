package treesitter

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/vyprai/vyql/internal/extract/lowering"
	"github.com/vyprai/vyql/internal/extract/parsecache"
	"github.com/vyprai/vyql/internal/usg"
)

func TestRustStringValuePreservesLiteralPayload(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{`"plain literal"`, `"plain literal"`},
		{`b"byte literal"`, `"byte literal"`},
		{`r#"raw literal"#`, `"raw literal"`},
		{`br##"raw byte literal"##`, `"raw byte literal"`},
		{`"line\nbreak"`, `"linenbreak"`},
	}
	for _, c := range cases {
		if got := rustStringValue(c.raw); got != c.want {
			t.Fatalf("rustStringValue(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestRustUnsafeImplMetadataIncludesSendBoundOnSyncImpl(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
pub struct QueueSender<T> {
    value: T,
}

unsafe impl<T: Send> Sync for QueueSender<T> {}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.rust.unsafe_impl" {
			continue
		}
		tokens := n.Prop("str_args")
		if strings.Contains(tokens, "trait:Sync") && strings.Contains(tokens, "bound:Send") {
			return
		}
	}
	t.Fatalf("unsafe Sync impl metadata did not include bound:Send; nodes=%#v", nodes)
}

func TestRustUnsafeImplSpecificMissingBoundObservations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
pub struct Boxed<T> {
    value: *mut T,
}

unsafe impl<T: Sized> Sync for Boxed<T> {}
unsafe impl<T: Sized> Send for Boxed<T> {}
unsafe impl<T: Send> Sync for VecBox<T> {}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if !hasRustAnalysisNode(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") {
		t.Fatalf("missing unsafe Sync observation; nodes=%#v", nodes)
	}
	if !hasRustAnalysisNode(nodes, "analysis.rust.unsafe_send_impl_missing_bound") {
		t.Fatalf("missing unsafe Send observation; nodes=%#v", nodes)
	}
	if countRustAnalysisNodes(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") != 1 {
		t.Fatalf("bounded Sync impl should not emit missing-bound observation; nodes=%#v", nodes)
	}
}

func TestRustUnsafeImplBoundsAttachToParameters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
pub struct RawRwLock;
pub trait GuardMarker {}

pub struct MappedRwLockReadGuard<'a, R: RawRwLock, T: ?Sized> {
    raw: &'a R,
    data: *const T,
}

pub struct MappedRwLockWriteGuard<'a, R: RawRwLock, T: ?Sized> {
    raw: &'a R,
    data: *mut T,
}

pub struct Marker(*mut ());

// A bound on an associated type constrains a projection, not the parameter:
// neither guard's parameter carries a Send or Sync bound of its own.
unsafe impl<'a, R: RawRwLock + 'a, T: ?Sized + 'a> Send
    for MappedRwLockReadGuard<'a, R, T>
where
    R::GuardMarker: Send,
{
}

unsafe impl<'a, R: RawRwLock + 'a, T: ?Sized + 'a> Send
    for MappedRwLockWriteGuard<'a, R, T>
where
    R::GuardMarker: Send,
{
}

// Either bound on the parameter makes the impl conditional.
unsafe impl<'a, R: RawRwLock + 'a, T: ?Sized + Sync + 'a> Send
    for MappedRwLockReadGuard<'a, R, T>
where
    R::GuardMarker: Send,
{
}

unsafe impl<T> Send for BoundedInWhere<T> where T: Send {}

// A concrete impl asserts thread safety for a fully known type.
unsafe impl Sync for Marker {}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if countRustAnalysisNodes(nodes, "analysis.rust.unsafe_send_impl_missing_bound") != 2 {
		t.Fatalf("want missing-bound on the two unparameterised guard impls only; nodes=%#v", nodes)
	}
	if hasRustAnalysisNode(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") {
		t.Fatalf("concrete Sync impl should not emit missing-bound observation; nodes=%#v", nodes)
	}
}

func TestRustUnsafeImplBoundOnUnheldParameterDoesNotDischarge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
use core::marker::PhantomData;

pub struct Wrapper<A, B> {
    handle: *mut B,
    marker: PhantomData<A>,
}

pub struct Claim<C, D> {
    handle: *mut D,
    marker: PhantomData<C>,
}

// The Send bound is on A, which no field holds; B is what crosses threads.
unsafe impl<T: Send, U> Send for Wrapper<T, U> {}

// The same shape through a where clause rather than the parameter list.
unsafe impl<T, U> Sync for Claim<T, U> where T: Send {}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if countRustAnalysisNodes(nodes, "analysis.rust.unsafe_send_impl_missing_bound") != 1 {
		t.Fatalf("a Send bound on the PhantomData parameter should not discharge the held one; nodes=%#v", nodes)
	}
	if countRustAnalysisNodes(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") != 1 {
		t.Fatalf("a where-clause Send bound on the PhantomData parameter should not discharge the held one; nodes=%#v", nodes)
	}
}

func TestRustUnsafeImplBoundThroughHeldParameterBoundDischarges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
use core::marker::PhantomData;

pub trait ExpanderInterface {}
pub trait IOMutex<T> {}
pub trait Sentinel {}

pub struct Expander<EI> {
    iface: EI,
}

pub struct ImmediateIO<M, EI>(M, PhantomData<EI>)
where
    M: IOMutex<Expander<EI>>,
    EI: ExpanderInterface;

// EI's own Send is the licence: M's bound names EI, so the Sync promise is
// conditional on the parameter the field holds.
unsafe impl<M, EI> Sync for ImmediateIO<M, EI>
where
    M: IOMutex<Expander<EI>>,
    EI: ExpanderInterface + Send,
{
}

pub struct PinSlab<T> {
    inner: Vec<Box<T>>,
}

pub struct Unordered<F, S>
where
    S: Sentinel,
{
    slab: PinSlab<F>,
    _marker: PhantomData<S>,
}

// S's Send licenses nothing here: the slab holds F, and F's own bounds --
// there are none -- never name S.
unsafe impl<T, S> Send for Unordered<T, S> where S: Send + Sentinel {}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if hasRustAnalysisNode(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") {
		t.Fatalf("a Send bound on the parameter the held parameter's bound names discharges; nodes=%#v", nodes)
	}
	if countRustAnalysisNodes(nodes, "analysis.rust.unsafe_send_impl_missing_bound") != 1 {
		t.Fatalf("a Send bound on a parameter no held bound names does not discharge; nodes=%#v", nodes)
	}
}

func TestRustUnsafeImplBoundOnHeldParameterStillDischarges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
use core::marker::PhantomData;

pub struct Wrapper<A, B> {
    handle: *mut B,
    marker: PhantomData<A>,
}

pub struct Claim<C, D> {
    handle: *mut D,
    marker: PhantomData<C>,
}

unsafe impl<T: Send, U: Send> Send for Wrapper<T, U> {}

unsafe impl<T, U: Sync> Sync for Claim<T, U> where T: Send {}

// No field in this file holds the parameter at all, so the declared set is
// judged as a whole and the bound still answers for it.
unsafe impl<T: Send, U> Send for Elsewhere<T, U> {}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if hasRustAnalysisNode(nodes, "analysis.rust.unsafe_send_impl_missing_bound") ||
		hasRustAnalysisNode(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") {
		t.Fatalf("a bound on the held parameter still discharges; nodes=%#v", nodes)
	}
}

// rustFiles writes name→src into dir and returns the paths, so a test can hand
// ExtractRust the multi-file crate the trait index exists to read.
func rustFiles(t *testing.T, dir string, files map[string]string) []string {
	t.Helper()
	var paths []string
	for name, src := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func rustNodes(t *testing.T, files []string, dir string) []usg.Node {
	t.Helper()
	prog, err := ExtractRust(files, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	return nodes
}

// The shape a fix takes when it moves the bounds off the impl and onto the
// trait: rusb's UsbContext is declared in context.rs while Device<T>'s impls
// live in device.rs, so the declaration has to be resolved across files to be
// read at all.
func TestRustUnsafeImplNamedBoundResolvingToSupertraitDischarges(t *testing.T) {
	dir := t.TempDir()
	nodes := rustNodes(t, rustFiles(t, dir, map[string]string{
		"src/context.rs": `
use std::sync::Arc;

pub struct Context {
    inner: Arc<ContextInner>,
}

struct ContextInner {
    raw: *mut u8,
}

unsafe impl Sync for Context {}
unsafe impl Send for Context {}

pub trait Hotplug<T: UsbContext> {
    fn device_arrived(&mut self, device: Device<T>);
}

pub trait UsbContext: Clone + Sized + Send + Sync {
    fn as_raw(&self) -> *mut u8;
}
`,
		"src/device.rs": `
use crate::UsbContext;

pub struct Device<T: UsbContext> {
    context: T,
    device: *mut u8,
}

unsafe impl<T: UsbContext> Send for Device<T> {}
unsafe impl<T: UsbContext> Sync for Device<T> {}
`,
	}), dir)
	if hasRustAnalysisNode(nodes, "analysis.rust.unsafe_send_impl_missing_bound") ||
		hasRustAnalysisNode(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") {
		t.Fatalf("a named bound whose trait requires Send and Sync discharges; nodes=%#v", nodes)
	}
}

// The same files with the trait still saying nothing about thread safety: the
// promise is unconditional and has to keep reporting.
func TestRustUnsafeImplNamedBoundWithoutAutoTraitSupertraitStillReports(t *testing.T) {
	dir := t.TempDir()
	nodes := rustNodes(t, rustFiles(t, dir, map[string]string{
		"src/context.rs": `
pub trait UsbContext: Clone + Sized {
    fn as_raw(&self) -> *mut u8;
}
`,
		"src/device.rs": `
use crate::UsbContext;

pub struct Device<T: UsbContext> {
    context: T,
    device: *mut u8,
}

unsafe impl<T: UsbContext> Send for Device<T> {}
unsafe impl<T: UsbContext> Sync for Device<T> {}
`,
	}), dir)
	if countRustAnalysisNodes(nodes, "analysis.rust.unsafe_send_impl_missing_bound") != 1 ||
		countRustAnalysisNodes(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") != 1 {
		t.Fatalf("a named bound whose trait requires nothing of thread safety still reports; nodes=%#v", nodes)
	}
}

// A supertrait reached through another named supertrait, and the where-clause
// spelling of one, carry the same requirement as a direct one.
func TestRustUnsafeImplSupertraitThroughNamedSupertraitDischarges(t *testing.T) {
	dir := t.TempDir()
	nodes := rustNodes(t, rustFiles(t, dir, map[string]string{
		"src/traits.rs": `
pub trait Raw: Send {}

pub trait Ctx<T>: Clone + Raw {}

pub trait Scope where Self: Sync {}
`,
		"src/handle.rs": `
use crate::{Ctx, Scope};

pub struct Handle<C> {
    ctx: C,
}

unsafe impl<C: Ctx<u8>> Send for Handle<C> {}
unsafe impl<S: Scope> Sync for Handle<S> {}
`,
	}), dir)
	if hasRustAnalysisNode(nodes, "analysis.rust.unsafe_send_impl_missing_bound") ||
		hasRustAnalysisNode(nodes, "analysis.rust.unsafe_sync_impl_missing_bound") {
		t.Fatalf("a bound naming a trait that requires the auto trait through another supertrait discharges; nodes=%#v", nodes)
	}
}

// A bound on the trait's own type parameter constrains the parameter, not the
// type implementing the trait, so it licenses nothing here.
func TestRustUnsafeImplTraitParameterBoundIsNotASupertrait(t *testing.T) {
	dir := t.TempDir()
	nodes := rustNodes(t, rustFiles(t, dir, map[string]string{
		"src/context.rs": `
pub trait UsbContext: Clone + Sized + Send + Sync {
    fn as_raw(&self) -> *mut u8;
}

pub trait Hotplug<T: UsbContext> {
    fn device_arrived(&mut self, device: *mut u8);
}
`,
		"src/hotplug.rs": `
use crate::Hotplug;

pub struct Registration<H> {
    callback: H,
}

unsafe impl<H: Hotplug<u8>> Send for Registration<H> {}
`,
	}), dir)
	if countRustAnalysisNodes(nodes, "analysis.rust.unsafe_send_impl_missing_bound") != 1 {
		t.Fatalf("a bound on the trait's own parameter is not a supertrait of the trait; nodes=%#v", nodes)
	}
}

// Two declarations of one name with different supertraits answer for neither:
// the scan cannot say which one a bound names.
func TestRustUnsafeImplAmbiguouslyDeclaredTraitDoesNotDischarge(t *testing.T) {
	dir := t.TempDir()
	nodes := rustNodes(t, rustFiles(t, dir, map[string]string{
		"src/a.rs": `
pub trait Ctx: Clone + Sized + Send + Sync {
    fn as_raw(&self) -> *mut u8;
}
`,
		"src/b.rs": `
pub trait Ctx: Clone + Sized {
    fn reset(&self);
}
`,
		"src/device.rs": `
use crate::Ctx;

pub struct Device<T: Ctx> {
    context: T,
}

unsafe impl<T: Ctx> Send for Device<T> {}
`,
	}), dir)
	if countRustAnalysisNodes(nodes, "analysis.rust.unsafe_send_impl_missing_bound") != 1 {
		t.Fatalf("an ambiguously declared trait does not discharge; nodes=%#v", nodes)
	}
}

// A module's bounds are now read against declarations in files it never
// mentions, so its cached body has to stop being replayed the moment one of
// those declarations changes -- the fix that quiets an impl is written in the
// trait's file, not the impl's.
func TestRustTraitSupertraitChangeIsNotServedFromTheParseCache(t *testing.T) {
	dir := t.TempDir()
	traits := filepath.Join(dir, "traits.rs")
	device := filepath.Join(dir, "device.rs")
	if err := os.WriteFile(device, []byte(`
use crate::Ctx;

pub struct Device<T: Ctx> {
    context: T,
}

unsafe impl<T: Ctx> Send for Device<T> {}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	declare := func(supertraits string) {
		t.Helper()
		if err := os.WriteFile(traits, []byte("pub trait Ctx: "+supertraits+" {\n    fn as_raw(&self) -> *mut u8;\n}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := parsecache.OpenTransient(t.TempDir())
	if err != nil {
		t.Fatalf("OpenTransient: %v", err)
	}
	restore := parsecache.SetShared(c)
	t.Cleanup(func() {
		restore()
		_ = c.Close()
	})

	declare("Clone + Sized")
	if got := countRustAnalysisNodes(rustCachedNodes(t, []string{traits, device}, dir, c), "analysis.rust.unsafe_send_impl_missing_bound"); got != 1 {
		t.Fatalf("first scan: %d missing-bound observations, want 1", got)
	}
	declare("Clone + Sized + Send + Sync")
	if got := countRustAnalysisNodes(rustCachedNodes(t, []string{traits, device}, dir, c), "analysis.rust.unsafe_send_impl_missing_bound"); got != 0 {
		t.Fatalf("second scan replayed a module built against the old declaration: %d missing-bound observations", got)
	}
}

// rustCachedNodes is rustNodes for a scan whose modules come back as cache
// stubs: the lowerer is handed the cache so it can decode the bodies on demand.
func rustCachedNodes(t *testing.T, files []string, dir string, c *parsecache.Cache) []usg.Node {
	t.Helper()
	prog, err := ExtractRust(files, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.LowerTypedDeferred(prog, true, nil, c)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	return nodes
}

// The header reader is what keeps a licence honest: a bound on the trait's own
// type parameter is not a supertrait, and prose in front of the keyword is not
// a declaration.
func TestRustTraitDeclarationSupertraits(t *testing.T) {
	cases := []struct {
		src  string
		want []string
	}{
		{"pub trait Ctx: Clone + Sized + Send + Sync {\n    fn as_raw(&self);\n}\n", []string{"Clone", "Sized", "Send", "Sync"}},
		{"pub trait Ctx: Clone + Sized {\n    fn as_raw(&self);\n}\n", []string{"Clone", "Sized"}},
		{"pub trait Ctx {\n    fn as_raw(&self);\n}\n", nil},
		// a bound on the trait's own parameter, in either spelling, constrains
		// the parameter and not the type implementing the trait
		{"pub trait Foo<T> where T: Send {}\n", nil},
		{"pub trait Hotplug<T: UsbContext> {}\n", nil},
		{"pub trait Foo<T: Iterator<Item = u8>>: Clone {}\n", []string{"Clone"}},
		// the where-clause spelling of a supertrait, and a predicate beside it
		{"pub trait Scope where Self: Sync {}\n", []string{"Sync"}},
		{"pub trait Scope<T> where T: Clone, Self: Sync {}\n", []string{"Sync"}},
		// paths and generic arguments in a supertrait list
		{"pub trait Ctx: libusb::Raw<u8> + Send {}\n", []string{"Raw", "Send"}},
		{"pub trait Ctx<'a>: Raw<'a> + Send {}\n", []string{"Raw", "Send"}},
		{"unsafe auto trait Ctx: Send {}\n", []string{"Send"}},
		// prose is not a declaration
		{"/// trait Ctx: Send\npub trait Ctx {}\n", nil},
		{"/* trait Ctx: Send */\npub trait Ctx {}\n", nil},
	}
	for _, c := range cases {
		src := []byte(c.src)
		var got []string
		for _, loc := range rsTraitDeclPattern.FindAllSubmatchIndex(src, -1) {
			if !rsTraitDeclLinePrefixOK(src, loc[0]) {
				continue
			}
			got = append(got, rsTraitHeaderSupertraits(src[loc[3]:])...)
		}
		if strings.Join(rsSortedNames(got), ",") != strings.Join(rsSortedNames(c.want), ",") {
			t.Errorf("%q: supertraits = %v, want %v", c.src, got, c.want)
		}
	}
}

func rsSortedNames(names []string) []string {
	out := append([]string(nil), names...)
	sort.Strings(out)
	return out
}

func TestRustFfiEnumLayoutSpecificObservation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
#[repr(C)]
pub enum WireKind {
    A = 0,
    B = 1,
}

#[repr(u32)]
pub enum StableKind {
    A = 0,
    B = 1,
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if countRustAnalysisNodes(nodes, "analysis.rust.ffi_enum_layout_risk") != 1 {
		t.Fatalf("expected only repr(C) enum to emit FFI layout observation; nodes=%#v", nodes)
	}
}

func TestRustFunctionContextIncludesAssignmentCallAndMatchTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
const DEVICE_STATUS: u64 = 20;

struct Config {
    driver_status: u8,
}

impl Config {
    fn write_common_config_byte(&mut self, offset: u64, value: u8) {
        match offset {
            DEVICE_STATUS => self.driver_status = value,
            _ => warn!("bad"),
        }
    }

    fn fixed_write_common_config_byte(&mut self, offset: u64, value: u8) {
        match offset {
            DEVICE_STATUS => self.set_device_status(value),
            _ => warn!("bad"),
        }
    }

    fn set_device_status(&mut self, status: u8) {
        self.driver_status = status;
    }
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	vuln := rustFunctionContextArgs(nodes, "write_common_config_byte")
	for _, want := range []string{
		"match_arm:DEVICE_STATUS",
		"assign:self.driver_status=value",
	} {
		if !strings.Contains(vuln, want) {
			t.Fatalf("rust vulnerable function context missing %q; context=%q", want, vuln)
		}
	}
	fixed := rustFunctionContextArgs(nodes, "fixed_write_common_config_byte")
	for _, want := range []string{
		"match_arm:DEVICE_STATUS",
		"call_path:self.set_device_status",
		"call_arg:self.set_device_status:value",
	} {
		if !strings.Contains(fixed, want) {
			t.Fatalf("rust fixed function context missing %q; context=%q", want, fixed)
		}
	}
	if strings.Contains(fixed, "assign:self.driver_status=value") {
		t.Fatalf("fixed write function should not directly assign driver_status; context=%q", fixed)
	}
}

func TestRustFunctionContextMarksRunTestsAutoApprovalExecutesCode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test_runner.rs")
	src := []byte(`
pub enum ApprovalRequirement {
    Auto,
    Required,
}

pub enum ToolCapability {
    ExecutesCode,
    Sandboxable,
}

pub struct RunTestsTool;
pub struct FixedRunTestsTool;

impl RunTestsTool {
    fn name(&self) -> &'static str {
        "run_tests"
    }

    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![ToolCapability::ExecutesCode, ToolCapability::Sandboxable]
    }

    fn command(&self) -> &'static str {
        "cargo test"
    }
}

impl FixedRunTestsTool {
    fn name(&self) -> &'static str {
        "run_tests"
    }

    fn capabilities(&self) -> Vec<ToolCapability> {
        vec![ToolCapability::ExecutesCode, ToolCapability::Sandboxable]
    }

    fn command(&self) -> &'static str {
        "cargo test"
    }

    fn fixed_approval_requirement(&self) -> ApprovalRequirement {
        ApprovalRequirement::Required
    }
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if countRustAnalysisNodes(nodes, "analysis.rust.run_tests_auto_approval_executes_code") != 1 {
		t.Fatalf("run_tests auto-approval observation missing: %#v", nodes)
	}
}

func TestRustFunctionContextIncludesModexpBitLengthArithmetic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
fn calculate_iteration_count(exp_length: u64, exponent: &BigUint) -> u64 {
    let mut iteration_count = 0;
    if exp_length > 32 {
        let bytes: [u8; 32] = [0xFF; 32];
        let max_256_bit_uint = BigUint::from_bytes_be(&bytes);
        iteration_count =
            (8 * (exp_length - 32)) + ((exponent.bitand(max_256_bit_uint)).bits() - 1);
    }
    iteration_count
}

fn fixed_calculate_iteration_count(exp_length: u64, exponent: &BigUint) -> u64 {
    let mut iteration_count = 0;
    if exp_length > 32 {
        let bytes: [u8; 32] = [0xFF; 32];
        let max_256_bit_uint = BigUint::from_bytes_be(&bytes);
        iteration_count =
            (8 * (exp_length - 32)) + exponent.bitand(max_256_bit_uint).bits() - 1;
    }
    iteration_count
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	vuln := rustFunctionContextArgs(nodes, "calculate_iteration_count")
	for _, want := range []string{
		"call_path:exponent.bitand",
		"((exponent.bitand(max_256_bit_uint)).bits()-1)",
	} {
		if !strings.Contains(vuln, want) {
			t.Fatalf("rust modexp vulnerable function context missing %q; context=%q", want, vuln)
		}
	}
	fixed := rustFunctionContextArgs(nodes, "fixed_calculate_iteration_count")
	if !strings.Contains(fixed, "(8*(exp_length-32))+exponent.bitand(max_256_bit_uint).bits()-1") {
		t.Fatalf("rust modexp fixed function context missing reordered subtraction; context=%q", fixed)
	}
	if strings.Contains(fixed, "((exponent.bitand(max_256_bit_uint)).bits()-1)") {
		t.Fatalf("fixed modexp context should not contain parenthesized bits-minus-one term; context=%q", fixed)
	}
}

func TestRustSerdeStructFieldMetadataIncludesDependencyMapValidationTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.rs")
	src := []byte(`
use serde::{Deserialize, Serialize};

type Dependencies = std::collections::HashMap<String, String>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageConfig {
    #[serde(default, serialize_with = "ordered_map")]
    pub dependencies: Dependencies,
    #[serde(
        default,
        alias = "dev-dependencies",
        serialize_with = "ordered_map",
        deserialize_with = "dependencies_map::deserialize"
    )]
    pub dev_dependencies: Dependencies,
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	var deps, devDeps string
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.rust.serde_field" {
			continue
		}
		args := n.Prop("str_args")
		switch {
		case strings.Contains(args, "field:dependencies"):
			deps = args
		case strings.Contains(args, "field:dev_dependencies"):
			devDeps = args
		}
	}
	for _, want := range []string{
		"struct_name:PackageConfig",
		"derive:Deserialize",
		"field:dependencies",
		"field_type:Dependencies",
		"serde_attr:default",
		"serde_attr:serialize_with",
		"serde_serialize_with:ordered_map",
		"semantic:dependency_map",
	} {
		if !strings.Contains(deps, want) {
			t.Fatalf("serde dependency field metadata missing %q; context=%q", want, deps)
		}
	}
	if strings.Contains(deps, "serde_attr:deserialize_with") {
		t.Fatalf("vulnerable dependency field should not have deserialize_with token; context=%q", deps)
	}
	if countRustAnalysisNodes(nodes, "analysis.rust.unvalidated_dependency_map_key_deserialization") != 1 {
		t.Fatalf("expected exactly one unvalidated dependency-map observation; nodes=%#v", nodes)
	}
	for _, want := range []string{
		"field:dev_dependencies",
		"serde_alias:dev-dependencies",
		"serde_attr:deserialize_with",
		"serde_deserialize_with:dependencies_map::deserialize",
		"semantic:dependency_map",
	} {
		if !strings.Contains(devDeps, want) {
			t.Fatalf("serde dev dependency field metadata missing %q; context=%q", want, devDeps)
		}
	}
}

func rustFunctionContextArgs(nodes []usg.Node, name string) string {
	for _, n := range nodes {
		if n.Type != "code.Call" || n.Prop("callee_path") != "analysis.function.context" {
			continue
		}
		args := n.Prop("str_args")
		if strings.Contains(args, "name="+name) {
			return args
		}
	}
	return ""
}

func hasRustAnalysisNode(nodes []usg.Node, path string) bool {
	return countRustAnalysisNodes(nodes, path) > 0
}

func countRustAnalysisNodes(nodes []usg.Node, path string) int {
	count := 0
	for _, n := range nodes {
		if n.Type == "code.Call" && n.Prop("callee_path") == path {
			count++
		}
	}
	return count
}

func TestRustFunctionContextRecordsExternAbi(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	src := []byte(`
extern "C"
fn c_proxy(userdata: *mut u8) {
    let callback = get(userdata);
    callback(1);
}

extern
fn default_abi(x: i32) {
    work(x);
}

extern "C-unwind"
fn unwinding(x: i32) {
    work(x);
}

fn plain(x: i32) {
    work(x);
}
`)
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := ExtractRust([]string{path}, dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lowering.Lower(prog, true)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := g.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"c_proxy":     "abi=C",
		"default_abi": "abi=C",
		"unwinding":   "abi=C-unwind",
	} {
		got := rustFunctionContextArgs(nodes, name)
		if !strings.Contains(got, want) {
			t.Fatalf("extern function %s context missing %q; context=%q", name, want, got)
		}
	}
	if got := rustFunctionContextArgs(nodes, "plain"); strings.Contains(got, "abi=") {
		t.Fatalf("plain function context carries an abi token; context=%q", got)
	}
}
