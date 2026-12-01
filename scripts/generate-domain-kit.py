#!/usr/bin/env python3
"""Generate app-owned Swift, Kotlin and TypeScript sources from a Colophon registry manifest."""
import argparse
import json
from pathlib import Path
import re
import sys
import tempfile

from domain_emitters import emit_external_kits
from domain_swift import compile_module


FORMAT = "colophon/domain-module/1"
JSON_TYPES = {"array", "boolean", "integer", "null", "number", "object", "string"}
KOTLIN_KEYWORDS = set(
    "as break class continue do else false for fun if in interface is null object package "
    "return super this throw true try typealias typeof val var when while".split()
)


def member(obj, key, kind, path):
    if not isinstance(obj, dict) or not isinstance(obj.get(key), kind):
        label = {dict: "object", list: "array", str: "string", int: "integer"}[kind]
        raise ValueError(f"{path}.{key}: expected JSON {label}")
    return obj[key]


def select_namespace(manifest, wanted):
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise ValueError(f"expected a {FORMAT} manifest")
    namespaces = {}
    module_ids = set()
    for i, module in enumerate(member(manifest, "modules", list, "manifest")):
        path = f"modules[{i}]"
        module_id = member(module, "moduleId", str, path)
        if not module_id or module_id in module_ids:
            raise ValueError(f"{path}.moduleId must be nonempty and unique")
        module_ids.add(module_id)
        for key in ("rulesVersion", "cacheVersion"):
            value = member(module, key, int, path)
            if type(value) is not int or not 1 <= value <= 0xffffffff:
                raise ValueError(f"{path}.{key} must be a positive 32-bit integer")
        owned = member(module, "namespaces", list, path)
        if not owned:
            raise ValueError(f"{path}.namespaces must contain a namespace")
        for j, entry in enumerate(owned):
            name = member(entry, "namespace", str, f"{path}.namespaces[{j}]")
            if not name or name in namespaces:
                raise ValueError(f"empty or duplicate namespace {name!r}")
            namespaces[name] = entry
    if wanted is None and len(namespaces) == 1:
        return next(iter(namespaces.values()))
    if wanted not in namespaces:
        names = ", ".join(namespaces) or "(none)"
        if wanted is not None:
            raise ValueError(f"unknown namespace {wanted!r}; available: {names}")
        raise ValueError(f"select a namespace with --namespace; available: {names}")
    return namespaces[wanted]


def kit_schema(schema, path, root=None, refs=()):
    """Normalize the JSON Schema shapes represented by the three kits.

    Value restrictions (such as size, pattern and range) stay with the module.
    Refuse unsupported shape keywords instead of silently emitting open JSON.
    """
    if not isinstance(schema, dict):
        raise ValueError(f"{path} must be a JSON Schema object")
    if root is None:
        root = schema
    if "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            raise ValueError(f"{path}: expected a JSON Pointer local to this inputSchema or resultSchema")
        if ref in refs:
            raise ValueError(f"{path}: recursive reference {ref} is unsupported in generated kits")
        if set(schema) - {"$ref", "$defs", "definitions", "title", "description", "$comment"}:
            raise ValueError(f"{path}: a reference with sibling constraints is unsupported in generated kits")
        target = root
        for component in ref[2:].split("/"):
            key = component.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or key not in target:
                raise ValueError(f"{path}: unresolved reference {ref!r}")
            target = target[key]
        return kit_schema(target, path, root, refs + (ref,))
    unsupported = {"$dynamicRef", "allOf", "if", "then", "else", "prefixItems",
                   "patternProperties", "dependentSchemas", "unevaluatedProperties"}
    for key in sorted(unsupported.intersection(schema)):
        raise ValueError(f"{path}: {key} is unsupported in generated kits")
    normalized = dict(schema)
    kind = schema.get("type")
    if isinstance(kind, list):
        if not kind or any(not isinstance(t, str) or t not in JSON_TYPES for t in kind):
            raise ValueError(f"{path}.type must list JSON types")
        if len(set(kind)) != len(kind):
            raise ValueError(f"{path}.type has duplicate entries")
        if len(kind) == 1:
            return kit_schema({**schema, "type": kind[0]}, path, root, refs)
        if len(kind) != 2 or "null" not in kind:
            branches = []
            for t in kind:
                # JSON Schema's property/item keywords apply only to their own type.
                branch = {**schema, "type": t}
                if t != "object":
                    for key in ("properties", "required", "additionalProperties"):
                        branch.pop(key, None)
                if t != "array":
                    branch.pop("items", None)
                branches.append(kit_schema(branch, path, root, refs))
            return {"anyOf": branches}
    elif "type" in schema and (not isinstance(kind, str) or kind not in JSON_TYPES):
        raise ValueError(f"{path}.type is not a JSON type")
    if "enum" in schema:
        values = schema["enum"]
        if (not isinstance(values, list) or not values or
                not all(isinstance(v, str) for v in values) or len(set(values)) != len(values)):
            raise ValueError(f"{path}.enum must be a nonempty array of distinct strings")
    if "const" in schema and not isinstance(schema["const"], str):
        # Literal restrictions belong to the module; keep the scalar's wire type.
        types = {type(None): "null", bool: "boolean", int: "integer", float: "number"}
        literal_type = types.get(type(schema["const"]))
        if literal_type is None:
            raise ValueError(f"{path}.const must be a scalar")
        normalized.pop("const")
        normalized["type"] = literal_type
    for key in ("oneOf", "anyOf"):
        if key in schema:
            variants = member(schema, key, list, path)
            if not variants or ("oneOf" in schema and "anyOf" in schema):
                raise ValueError(f"{path}: expected one nonempty list of variants")
            if any(k in schema for k in ("properties", "items", "required", "enum", "const")):
                raise ValueError(f"{path}: declare shared fields and types inside each {key} variant")
            normalized[key] = [kit_schema(v, f"{path}.{key}[{i}]", root, refs) for i, v in enumerate(variants)]
            if len(variants) == 1:
                return normalized[key][0]
            if all(v.get("type") == "null" for v in normalized[key]):
                return {"type": "null"}
    if "properties" in schema:
        normalized["properties"] = {k: kit_schema(v, f"{path}.properties.{k}", root, refs)
                                    for k, v in member(schema, "properties", dict, path).items()}
    if "required" in schema:
        required = member(schema, "required", list, path)
        if not all(isinstance(k, str) for k in required):
            raise ValueError(f"{path}.required must list property names")
        # In JSON Schema a required key need not have a declared type.
        props = normalized.setdefault("properties", {})
        for k in required:
            props.setdefault(k, {})
    if "items" in schema:
        normalized["items"] = kit_schema(schema["items"], path + ".items", root, refs)
    extra = schema.get("additionalProperties", True)
    if not isinstance(extra, bool):
        normalized["additionalProperties"] = kit_schema(extra, path + ".additionalProperties", root, refs)
        if extra and normalized.get("properties"):
            raise ValueError(f"{path}: typed dictionaries with named properties are unsupported in generated kits")
    return normalized


def specs(entry, key):
    namespace = entry["namespace"]
    result = []
    seen = set()
    for i, spec in enumerate(member(entry, key, list, namespace)):
        path = f"{namespace}.{key}[{i}]"
        wire = member(spec, "name", str, path)
        if not wire or wire in seen:
            raise ValueError(f"{path}: empty or duplicate name {wire!r}")
        seen.add(wire)
        member(spec, "description", str, path)
        schema = kit_schema(member(spec, "inputSchema", dict, path), path + ".inputSchema")
        if (schema.get("type", "object") != "object" or
                any(k in schema for k in ("oneOf", "anyOf", "enum", "const"))):
            raise ValueError(f"{path}.inputSchema: expected an object record for session arguments")
        if isinstance(schema.get("additionalProperties"), dict) and schema["additionalProperties"]:
            raise ValueError(f"{path}.inputSchema: put typed dictionaries in a named argument")
        value = {"name": wire, "inputSchema": schema}
        if key == "queries":
            value["resultSchema"] = kit_schema(member(spec, "resultSchema", dict, path), path + ".resultSchema")
        result.append(value)
    return result


def generate(manifest, wanted, kotlin_package, output):
    entry = select_namespace(manifest, wanted)
    namespace = entry["namespace"]
    package = kotlin_package if kotlin_package is not None else namespace
    parts = package.split(".")
    if (parts[0] == "kotlin" or
            any(not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", p) or not p.strip("_") or p in KOTLIN_KEYWORDS
                for p in parts)):
        raise ValueError("supply a Kotlin package with --kotlin-package (e.g. com.example.game)")
    swift, shapes, commands, queries, returns, result_names = compile_module(
        namespace, specs(entry, "operations"), specs(entry, "queries"))
    # Finish all renderers before replacing any of the author's generated sources.
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as staging:
        root = Path(staging)
        emit_external_kits(root, namespace, package, shapes, commands, queries, returns, result_names)
        (root / "swift").mkdir()
        (root / "swift/DomainKit.swift").write_text(swift, encoding="utf-8")
        paths = [(source, output / source.relative_to(root)) for source in sorted(root.glob("*/*"))]
        for _, destination in paths:
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.is_dir():
                raise ValueError(f"expected a generated source file at {destination}")
        for source, destination in paths:
            source.replace(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="registry JSON file (or - for stdin)")
    parser.add_argument("--namespace", help="namespace to generate (optional for a one-namespace registry)")
    parser.add_argument("--output", required=True, type=Path, help="directory for the three generated sources")
    parser.add_argument("--kotlin-package", help="Kotlin package name (defaults to the namespace)")
    args = parser.parse_args()
    try:
        raw = sys.stdin.read() if str(args.manifest) == "-" else args.manifest.read_text(encoding="utf-8")
        generate(json.loads(raw), args.namespace, args.kotlin_package, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
