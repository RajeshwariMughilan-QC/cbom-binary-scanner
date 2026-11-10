"""Class-level reachability for managed code -- JVM, Android, .NET (dossier 0027, R4).

Rapid Type Analysis at class granularity (Bacon & Sweeney, OOPSLA 1996): a class is reached when
reached code names it; a reached class's methods are all reached -- virtual dispatch, framework
callbacks (`Activity.onCreate`, `Servlet.service`), static initialisers (JLS 12.4.1) all start
from the class. What a class names is its constant pool (JVMS 4.4.1; for .NET the TypeRef /
TypeDef / MemberRef tokens its methods use): every class its code can call, construct or load
-- lambdas and method references included, since their method handles are pool entries. A class
no reached class names cannot run, unless something loads it by name at run time: reflection,
`ServiceLoader`, `Assembly.Load` (Sui et al., ICSE 2020, name these as what static call graphs
miss) -- then "no path" is `unknown`, never `no`.

Coarse by design: a dead method inside a used class is `yes`. What this proves is the case that
matters most in practice -- whole classes nothing uses: test classes shipped in a jar, unused
library classes, dead code paths behind them.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from cbom_binary_scanner._internal.managed.cil_facts import callee_name
from cbom_binary_scanner._internal.managed.cilfile import CilMethod
from cbom_binary_scanner._internal.managed.classfile import InsnKind, ParsedClass
from cbom_binary_scanner._internal.managed.dotnet_metadata import DotNetMetadata
from cbom_binary_scanner._internal.params.reachability import Reach, reach


@dataclass(frozen=True)
class ClassInfo:
    references: frozenset[str]  # classes this class names (its constant pool / tokens)
    entry: bool = False  # a root by itself: has `main`, a manifest component, the CLI entry
    public: bool = True  # part of a library's API when the unit has no entry
    opaque: frozenset[str] = frozenset()  # run-time loading by name this class does


def class_reach(
    classes: Mapping[str, ClassInfo],
    callers: Iterable[str],
    *,
    owner_of: Mapping[str, str] | None = None,
) -> dict[str, Reach]:
    """Verdicts for callers (`owner.method`) of one unit -- a jar, a dex set, an assembly."""
    callers = list(callers)
    edges = {name: [r for r in info.references if r in classes] for name, info in classes.items()}
    roots = [name for name, info in classes.items() if info.entry]
    described = "the entry points"
    if not roots:  # a library: its API is its use (dossier 0027, roots table)
        roots = [name for name, info in classes.items() if info.public]
        described = "the library's public classes"
    reached: set[str] = set()
    stack = list(roots)
    while stack:
        name = stack.pop()
        if name not in reached:
            reached.add(name)
            stack.extend(edges.get(name, ()))
    dynamic = sorted({o for name in reached for o in classes[name].opaque})
    opaque = ""
    if dynamic:
        more = f" and {len(dynamic) - 3} more" if len(dynamic) > 3 else ""
        opaque = "reached code loads classes by name: " + ", ".join(dynamic[:3]) + more
    owner = owner_of or {}
    by_class = reach(
        edges,
        roots,
        {owner.get(c, c.rsplit(".", 1)[0]) for c in callers},
        opaque=opaque,
        roots_described=described,
    )
    return {c: by_class[owner.get(c, c.rsplit(".", 1)[0])] for c in callers}


# Java SE API: loading or invoking by a name known only at run time.
JVM_DYNAMIC_CALLS = frozenset(
    {
        "java/lang/Class.forName",
        "java/lang/Class.newInstance",
        "java/lang/ClassLoader.loadClass",
        "java/lang/reflect/Method.invoke",
        "java/lang/reflect/Constructor.newInstance",
        "java/util/ServiceLoader.load",
        "java/lang/invoke/MethodHandles$Lookup.findVirtual",
        "java/lang/invoke/MethodHandles$Lookup.findStatic",
        "java/lang/invoke/MethodHandles$Lookup.findConstructor",
    }
)


_MAIN_DESCRIPTOR = "([Ljava/lang/String;)V"  # JVMS 4.3.3: void main(String[])


def jvm_class_infos(classes: Iterable[ParsedClass]) -> dict[str, ClassInfo]:
    """`ClassInfo` per parsed class file of one unit."""
    out: dict[str, ClassInfo] = {}
    for parsed in classes:
        dynamic = {
            f"{insn.member.owner_internal_name}.{insn.member.member_name}"
            for method in parsed.methods
            for insn in method.instructions
            if insn.kind is InsnKind.INVOKE and insn.member is not None
        } & JVM_DYNAMIC_CALLS
        has_main = any(
            m.name == "main" and m.descriptor == _MAIN_DESCRIPTOR for m in parsed.methods
        )
        out[parsed.this_class] = ClassInfo(
            references=parsed.referenced_classes,
            entry=has_main,
            public=parsed.is_public,
            opaque=frozenset(dynamic),
        )
    return out


# .NET API: invoking or loading by a name known only at run time.
DOTNET_DYNAMIC_CALLS = frozenset(
    {
        "System/Reflection/MethodBase.Invoke",
        "System/Reflection/MethodInfo.Invoke",
        "System/Reflection/ConstructorInfo.Invoke",
        "System/Type.GetType",
        "System/Type.InvokeMember",
        "System/Activator.CreateInstance",
        "System/Reflection/Assembly.Load",
        "System/Reflection/Assembly.LoadFrom",
        "System/Reflection/Assembly.LoadFile",
        "System/AppDomain.CreateInstance",
    }
)
_TYPEDEF, _TYPEREF, _METHODDEF, _MEMBERREF = 0x02, 0x01, 0x06, 0x0A
_PUBLIC_VISIBILITY = {1, 2}  # ECMA-335 II.23.1.15: Public, NestedPublic


def _dotnet_type(namespace: str, name: str) -> str:
    return f"{namespace.replace('.', '/')}/{name}" if namespace else name


def dotnet_class_infos(
    metadata: DotNetMetadata, methods_by_rid: Mapping[int, CilMethod]
) -> tuple[dict[str, ClassInfo], dict[str, str]]:
    """`ClassInfo` per TypeDef of one assembly, and each call-site caller's type (callers are
    named as `cil_facts` names them: `Ns/Type.Method`, `#rid` for shared names)."""
    defs = [_dotnet_type(t.namespace, t.name) for t in metadata.type_definitions]
    every = frozenset(defs)
    references: dict[str, set[str]] = {d: set() for d in defs}
    opaque: dict[str, set[str]] = {d: set() for d in defs}
    for method in methods_by_rid.values():
        owner = _dotnet_type(method.owner_namespace, method.owner_name)
        refs, dyn = references.setdefault(owner, set()), opaque.setdefault(owner, set())
        for insn in method.instructions:
            if insn.member is not None and callee_name(insn.member) in DOTNET_DYNAMIC_CALLS:
                dyn.add(callee_name(insn.member))
            if insn.token is None:
                continue
            table, rid = insn.token >> 24, insn.token & 0xFFFFFF
            if table == _TYPEDEF and 0 < rid <= len(defs):
                refs.add(defs[rid - 1])
            elif table == _METHODDEF and rid in metadata.methods_by_rid:
                decl = metadata.methods_by_rid[rid]
                refs.add(_dotnet_type(decl.owner_namespace, decl.owner_name))
            elif table == _MEMBERREF and rid in metadata.member_refs_by_rid:
                row = metadata.member_refs_by_rid[rid]
                refs.add(_dotnet_type(row.owner_namespace, row.owner_name))
            elif table != _TYPEREF:
                # Field, MethodSpec, TypeSpec ...: not resolved to a type here. Assume it may name
                # any type of the assembly -- precision lost, never a miss.
                refs |= every
    entry_owner = ""
    token = metadata.entry_point_token
    if token >> 24 == _METHODDEF and (token & 0xFFFFFF) in metadata.methods_by_rid:
        decl = metadata.methods_by_rid[token & 0xFFFFFF]
        entry_owner = _dotnet_type(decl.owner_namespace, decl.owner_name)
    flags = metadata.type_def_flags
    infos = {
        d: ClassInfo(
            references=frozenset(references.get(d, set())),
            entry=d == entry_owner,
            public=(flags[i] & 0x7) in _PUBLIC_VISIBILITY if i < len(flags) else True,
            opaque=frozenset(opaque.get(d, set())),
        )
        for i, d in enumerate(defs)
    }
    shared = Counter(
        f"{_dotnet_type(m.owner_namespace, m.owner_name)}.{m.name}" for m in methods_by_rid.values()
    )
    owner_of: dict[str, str] = {}
    for rid, m in methods_by_rid.items():
        owner = _dotnet_type(m.owner_namespace, m.owner_name)
        caller = f"{owner}.{m.name}"
        owner_of[f"{caller}#{rid}" if shared[caller] > 1 else caller] = owner
    return infos, owner_of


# Android "App manifest overview": the components the system instantiates and calls into, and
# the Application subclass. `android:name` may be relative to the manifest's package (".Main").
_ANDROID_NAME = "{http://schemas.android.com/apk/res/android}name"
_ANDROID_TARGET = "{http://schemas.android.com/apk/res/android}targetActivity"
_COMPONENTS = frozenset(
    {
        "application",
        "activity",
        "activity-alias",
        "service",
        "receiver",
        "provider",
        "instrumentation",
    }
)
_DESCRIPTOR = re.compile(r"L([^;\s()]+);")


def android_entry_classes(manifest: bytes) -> frozenset[str]:
    """Internal class names of the components a binary `AndroidManifest.xml` declares."""
    from androguard.core.axml import AXMLPrinter  # the optional `android` extra

    try:
        root = AXMLPrinter(manifest).get_xml_obj()
    except Exception:
        return frozenset()
    if root is None:
        return frozenset()
    package = root.get("package") or ""
    out: set[str] = set()
    for element in root.iter():
        if element.tag not in _COMPONENTS:
            continue
        for attribute in (_ANDROID_NAME, _ANDROID_TARGET):
            name = element.get(attribute)
            if not name:
                continue
            if name.startswith("."):
                name = package + name
            elif "." not in name:
                name = f"{package}.{name}"
            out.add(name.replace(".", "/"))
    return frozenset(out)


def dex_class_infos(analysis: object, entries: frozenset[str]) -> dict[str, ClassInfo]:
    """`ClassInfo` per class of an androguard `Analysis`: what each class's instructions name
    (`L...;` in invoke, new-instance, const-class, field and type operands -- the dex analogue of
    a constant pool), whether the manifest declares it, ACC_PUBLIC, and run-time loading."""
    out: dict[str, ClassInfo] = {}
    for class_analysis in analysis.get_internal_classes():  # type: ignore[attr-defined]
        name = str(class_analysis.name)[1:-1]
        refs: set[str] = set()
        dynamic: set[str] = set()
        for method_analysis in class_analysis.get_methods():
            method = method_analysis.get_method()
            if not hasattr(method, "get_instructions"):
                continue
            try:
                instructions = list(method.get_instructions())
            except Exception:
                refs.add("*")
                continue
            for insn in instructions:
                text = insn.get_output()
                refs.update(_DESCRIPTOR.findall(text))
                for call in JVM_DYNAMIC_CALLS:
                    owner, member = call.rsplit(".", 1)
                    if f"L{owner};->{member}(" in text:
                        dynamic.add(call)
        try:
            public = bool(class_analysis.get_vm_class().get_access_flags() & 0x1)
        except Exception:
            public = True
        out[name] = ClassInfo(
            references=frozenset(refs - {name}),
            entry=name in entries,
            public=public,
            opaque=frozenset(dynamic),
        )
    if any("*" in info.references for info in out.values()):  # an undecodable method: any class
        every = frozenset(out)
        out = {
            n: ClassInfo(
                i.references | every if "*" in i.references else i.references,
                i.entry,
                i.public,
                i.opaque,
            )
            for n, i in out.items()
        }
    return out
