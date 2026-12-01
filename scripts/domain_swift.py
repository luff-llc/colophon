"""Generate typed Swift values and the wire shapes used by all three domain kits."""
import json
import re


def upper(s): return s[0].upper()+s[1:]
def enum_case(s):
    parts=re.split(r'[^a-zA-Z0-9_]',s)
    return parts[0]+''.join(upper(p) for p in parts[1:] if p)

def ident(s): return '`'+s+'`' if s in {'extension','repeat','default','case','self','init','operator','static','class','protocol','where','associatedtype','in','is','as','return','nil','true','false'} else s

def type_stem(wire):
    parts = re.findall(r'[a-zA-Z0-9_]+', wire)
    stem = ''.join(upper(part) for part in parts)
    if not stem:
        raise ValueError(f'Cannot derive a type name from {wire!r}')
    return '_' + stem if stem[0].isdigit() else stem


def swift_string(value):
    # Swift uses \u{...} for control characters. A doubled backslash also
    # keeps a wire value that contains interpolation syntax literal.
    escapes = {'"': '\\"', '\\': '\\\\', '\t': '\\t', '\n': '\\n', '\r': '\\r'}
    return '"' + ''.join(escapes.get(c, f'\\u{{{ord(c):x}}}' if ord(c) < 32 else c)
                         for c in value) + '"'


def case_labels(values):
    used = set()
    for index, value in enumerate(values, 1):
        label = enum_case(value)
        if not re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9]*', label) or label in ('_', 'self', 'Self') or label in used:
            label = f'variant{index}'
            while label in used:
                label += '_'
        used.add(label)
        yield label


def field_identifiers(names):
    """Choose Swift property names independently of the JSON keys."""
    used = {'additionalFields', 'self', 'super', '_', 'hashValue'}
    identifiers = {}
    for name in names:
        parts = re.findall(r'[A-Za-z0-9_]+', name)
        label = parts[0] + ''.join(upper(p) for p in parts[1:]) if parts else 'field'
        label = label[0].lower() + label[1:]
        if label[0].isdigit():
            label = 'field' + label
        while label in used:
            label += '_'
        used.add(label)
        identifiers[name] = label
    return identifiers


class Generator:
    def __init__(self, claimed=None):
        self.models = {}
        self.seen = {}
        self.shapes = {}
        # A shared name set enables collision checks on the external path, where
        # model names and schema keys come from an arbitrary module author.
        self.claimed = claimed
        self.external = claimed is not None

    def claim(self, name):
        if self.external:
            if name in self.claimed:
                raise ValueError(f'Duplicate generated type {name!r}')
            self.claimed.add(name)

    def identifier(self, name):
        # Escaping ordinary identifiers as well makes newly added Swift keywords safe.
        return f'`{name}`' if self.external else ident(name)

    def literal(self, value):
        return swift_string(value) if self.external else json.dumps(value)

    def swift_type(self, schema, name):
        schema=dict(schema)
        t=schema.get('type')
        if isinstance(t,list):
            nonnull=[v for v in t if v!='null']; schema['type']=nonnull[0]
            return 'DomainNullable<'+self.swift_type(schema,name)+'>'
        variants=schema.get('oneOf',schema.get('anyOf'))
        if variants:
            nonnull=[s for s in variants if s.get('type')!='null']
            if len(nonnull)!=len(variants):
                if self.external and not nonnull:
                    return 'DomainNull'
                if len(nonnull)==1: return 'DomainNullable<'+self.swift_type(nonnull[0],name)+'>'
                return 'DomainNullable<'+self.swift_type({'oneOf':nonnull},name)+'>'
            key=json.dumps(schema,sort_keys=True)
            if key in self.seen: return self.seen[key]
            self.seen[key]=name
            self.claim(name)
            cases=[]
            labels = [v.get('properties', {}).get('kind', {}).get('const') or f'variant{i}'
                      for i, v in enumerate(variants, 1)]
            if self.external:
                labels = case_labels(labels)
            for case, variant in zip(labels, variants):
                cases.append((case, self.swift_type(variant, name + upper(case))))
            self.shapes[name] = ('union', cases)
            lines=[f'public enum {name}: Codable, Hashable, Sendable {{']
            for case,ty in cases: lines.append(f'    case {self.identifier(case)}({ty})')
            lines+=['    public init(from decoder: any Decoder) throws {','        let c = try decoder.singleValueContainer()']
            for case,ty in cases: lines.append(f'        if let value = try? c.decode({ty}.self) {{ self = .{self.identifier(case)}(value); return }}')
            lines+=['        throw DecodingError.dataCorruptedError(in: c, debugDescription: "Unknown domain variant")','    }','    public func encode(to encoder: any Encoder) throws {','        var c = encoder.singleValueContainer()','        switch self {']
            for case,_ in cases: lines.append(f'        case .{self.identifier(case)}(let value): try c.encode(value)')
            lines+=['        }','    }','}']; self.models[name]='\n'.join(lines);return name
        if 'enum' in schema and all(isinstance(v,str) for v in schema['enum']):
            key=json.dumps(schema['enum'])
            if key in self.seen:return self.seen[key]
            self.seen[key]=name
            self.claim(name)
            values = schema['enum']
            self.shapes[name] = ('enum', values)
            labels = case_labels(values) if self.external else map(enum_case, values)
            declarations = [f'    case {self.identifier(label)} = {self.literal(v)}'
                            for label, v in zip(labels, values)]
            self.models[name] = '\n'.join([f'public enum {name}: String, Codable, Hashable, Sendable {{', *declarations, '}'])
            return name
        if 'const' in schema:
            v=schema['const']
            if isinstance(v,str): return self.swift_type({'type':'string','enum':[v]},name)
            return 'Int'
        if t=='array':return '['+self.swift_type(schema.get('items',{}),name+'Element')+']'
        if t == 'null' and self.external:
            return 'DomainNull'
        if t=='object' or 'properties' in schema:
            if not schema.get('properties'):
                return '[String: '+self.swift_type(schema.get('additionalProperties') if isinstance(schema.get('additionalProperties'),dict) else {},name+'Value')+']'
            key=json.dumps(schema,sort_keys=True)
            if key in self.seen:return self.seen[key]
            self.seen[key]=name
            self.struct(name,schema)
            return name
        return {'string':'String','integer':'Int','number':'Double','boolean':'Bool','null':'DomainJSON'}.get(t,'DomainJSON')
    def struct(self,name,schema,conformance=None,statics='',extras=True,types=None):
        self.claim(name)
        required=schema.get('required',[]); props=schema.get('properties',{})
        local = field_identifiers(props) if self.external else {key: key for key in props}
        receiver = 'self.' if self.external else ''
        fields=[]
        for k,v in props.items():
            ty=types[k] if types and k in types else self.swift_type(v,name+upper(local[k]))
            optional=k not in required
            fields.append((k,ty,optional))
        self.shapes[name] = ('record', fields)
        lines=[f'public struct {name}: {conformance or "Codable, Hashable, Sendable"} {{']
        if statics:lines.extend('    '+l for l in statics.splitlines())
        def prop(key):
            return self.identifier(local[key])
        for k,ty,opt in fields:lines.append(f'    public var {prop(k)}: {ty}'+('?' if opt else ''))
        if extras:lines.append('    public var additionalFields: [String: DomainJSON]')
        args=[f'{prop(k)}: {ty}'+('? = nil' if opt else '') for k,ty,opt in fields]
        if extras:args+=['additionalFields: [String: DomainJSON] = [:]']
        lines.append('    public init('+', '.join(args)+') {')
        for k,_,_ in fields:lines.append(f'        self.{prop(k)} = {prop(k)}')
        if extras:lines.append('        self.additionalFields = additionalFields')
        lines+=['    }','    public init(from decoder: any Decoder) throws {','        let c = try decoder.container(keyedBy: DomainCodingKey.self)']
        for k,ty,opt in fields:
            key = f'.init({self.literal(k)})'
            expr=f'try c.decode({ty}.self, forKey: {key})'
            # A nullable patch field (or open JSON) keeps explicit null distinct from omission;
            # any other optional field reads null as absent, like Kotlin and TypeScript.
            if opt and (ty.startswith('DomainNullable<') or ty in ('DomainJSON', 'DomainNull')):expr=f'c.contains({key}) ? {expr} : nil'
            elif opt:expr=f'try c.decodeIfPresent({ty}.self, forKey: {key})'
            lines.append(f'        {receiver}{prop(k)} = {expr}')
        known_keys = ', '.join(self.literal(k) for k, _, _ in fields)
        if extras:
            lines+=['        additionalFields = [:]',f'        let known: Set<String> = [{known_keys}]','        for key in c.allKeys where !known.contains(key.stringValue) {','            additionalFields[key.stringValue] = try c.decode(DomainJSON.self, forKey: key)','        }']
        lines+=['    }','    public func encode(to encoder: any Encoder) throws {','        var c = encoder.container(keyedBy: DomainCodingKey.self)']
        if extras:
            lines += [f'        let known: Set<String> = [{known_keys}]','        for (key, value) in additionalFields where !known.contains(key) { try c.encode(value, forKey: .init(key)) }']
        for k,_,opt in fields:lines.append(f'        try c.encode{"IfPresent" if opt else ""}({receiver}{prop(k)}, forKey: .init({self.literal(k)}))')
        lines+=['    }','}'];self.models[name]='\n'.join(lines)
        if not fields and not extras:
            self.models[name]=self.models[name].replace('let c = try decoder.container', '_ = try decoder.container').replace('var c = encoder.container', '_ = encoder.container')


def compile_module(namespace, operations, queries):
    """Compile one registry namespace into Swift source and shared wire shapes."""
    claimed = {'TypedDomainCommand', 'ModuleDomainQuery'}
    inputs = Generator(claimed)
    results = Generator(claimed)
    commands = []
    requests = []
    returns = {}
    wire_namespace = swift_string(namespace)

    for operation in operations:
        wire = operation['name']
        name = type_stem(wire) + 'Command'
        inputs.struct(name, operation['inputSchema'], conformance='TypedDomainCommand',
                      statics=f'public static let namespace = {wire_namespace}\n'
                              f'public static let kind = {swift_string(wire)}')
        commands.append((wire, name))

    for query in queries:
        wire = query['name']
        stem = type_stem(wire)
        name = stem + 'Query'
        value = results.swift_type(query['resultSchema'], stem + 'Value')
        inputs.struct(name, query['inputSchema'], conformance='ModuleDomainQuery',
                      statics=f'public static let namespace = {wire_namespace}\n'
                              f'public static let name = {swift_string(wire)}\n'
                              f'public typealias Value = {value}')
        requests.append((wire, name))
        returns[wire] = value

    declarations = ['// Generated from the Colophon domain module manifest.',
                    'import Foundation\nimport ColophonSession']
    declarations.extend(inputs.models.values())
    declarations.extend(results.models.values())
    source = '\n\n'.join(declarations) + '\n'
    return source, {**inputs.shapes, **results.shapes}, commands, requests, returns, set(results.shapes)
