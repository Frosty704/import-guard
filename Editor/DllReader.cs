using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Mono.Cecil;
using Mono.Cecil.Cil;

namespace ImportGuard
{
    /// <summary>
    /// Takes a .NET DLL apart without loading or running it: its texts, what it calls,
    /// which programs it starts, and what runs without a click.
    /// </summary>
    internal class DllReader
    {
        /// <summary>One line per text constant (in quotes) and per thing it calls (Type.Member), so the source rules work on it.</summary>
        public string Text { get; private set; }
        public readonly List<string> Commands = new List<string>();
        public bool CarriesProgram, LoadsBytes, AutoRunStarts, AutoRunLoads;

        static readonly HashSet<string> AutoRunAttributes = new HashSet<string>
            { "InitializeOnLoadAttribute", "InitializeOnLoadMethodAttribute", "DidReloadScripts", "InitializeOnEnterPlayModeAttribute", "ExecuteAlways", "ExecuteInEditMode" };
        static readonly HashSet<string> AutoRunBases = new HashSet<string> { "AssetPostprocessor", "AssetModificationProcessor" };
        // Unity calls these when a component, asset or window is created.
        static readonly HashSet<string> UnityEvents = new HashSet<string> { ".cctor", ".ctor", "Awake", "OnEnable", "Start", "Update", "OnValidate", "CreateGUI", "OnGUI" };

        /// <returns>null when it is not a .NET DLL.</returns>
        public static DllReader Read(string file)
        {
            try
            {
                using (var module = ModuleDefinition.ReadModule(file, new ReaderParameters { ReadSymbols = false }))
                    return new DllReader(module);
            }
            catch (BadImageFormatException) { return null; }
        }

        DllReader(ModuleDefinition module)
        {
            var text = new StringBuilder();
            var seen = new HashSet<string>();
            void Line(string s) { if (seen.Add(s)) text.Append(s).Append('\n'); }

            var types = module.GetTypes().ToList();
            var starters = new HashSet<MethodDefinition>();
            var loaders = new HashSet<MethodDefinition>();

            foreach (var method in types.SelectMany(t => t.Methods))
            {
                if (method.IsPInvokeImpl) Line("DllImport " + method.PInvokeInfo?.EntryPoint);
                if (!method.HasBody) continue;
                bool usesProcess = false;
                foreach (var i in method.Body.Instructions)
                {
                    if (i.Operand is string s) Line("\"" + Regex.Replace(s, @"\s+", " ") + "\"");
                    else if (i.Operand is MethodReference call && call.DeclaringType != null)
                    {
                        string type = call.DeclaringType.Name;
                        Line(type + "." + call.Name.Replace("get_", "").Replace("set_", ""));
                        if (call.DeclaringType.Namespace == "System.Diagnostics" && (type == "Process" || type == "ProcessStartInfo"))
                        {
                            usesProcess = true;
                            if (call.Name == "Start") starters.Add(method);
                        }
                        if (type == "Assembly" && call.Name.StartsWith("Load") && call.Parameters.Count > 0 && call.Parameters[0].ParameterType is ArrayType)
                        {
                            LoadsBytes = true;
                            loaders.Add(method);
                        }
                    }
                }
                if (usesProcess) new CommandReader(method, Commands).Run();
            }
            foreach (var resource in module.Resources.OfType<EmbeddedResource>())
            {
                var data = resource.GetResourceData();
                if (data.Length > 64 && data[0] == 'M' && data[1] == 'Z') { CarriesProgram = true; Line("resource " + resource.Name); }
            }
            Text = text.ToString();

            if (starters.Count + loaders.Count == 0) return;
            var reached = Reach(types, AutoRunMethods(types));
            AutoRunStarts = reached.Overlaps(starters);
            AutoRunLoads = reached.Overlaps(loaders);
        }

        static IEnumerable<MethodDefinition> AutoRunMethods(List<TypeDefinition> types)
        {
            foreach (var type in types)
            {
                bool onLoad = type.CustomAttributes.Any(a => a.AttributeType.Name == "InitializeOnLoadAttribute");
                bool component = type.CustomAttributes.Any(a => a.AttributeType.Name.StartsWith("Execute") && AutoRunAttributes.Contains(a.AttributeType.Name));
                bool postprocessor = type.BaseType != null && AutoRunBases.Contains(type.BaseType.Name);
                foreach (var method in type.Methods)
                    if (postprocessor || onLoad && method.Name == ".cctor" || component && UnityEvents.Contains(method.Name) || method.CustomAttributes.Any(a => AutoRunAttributes.Contains(a.AttributeType.Name)))
                        yield return method;
            }
        }

        /// <summary>Everything in this DLL that can run from the given methods. When unsure, it counts as reachable.</summary>
        static HashSet<MethodDefinition> Reach(List<TypeDefinition> types, IEnumerable<MethodDefinition> start)
        {
            var byToken = types.SelectMany(t => t.Methods).ToLookup(m => m.Name);
            var ownTypes = new HashSet<TypeDefinition>(types);
            var reached = new HashSet<MethodDefinition>();
            var queue = new Queue<MethodDefinition>();
            void Add(MethodDefinition m) { if (m != null && reached.Add(m)) queue.Enqueue(m); }
            TypeDefinition Own(TypeReference t)
            {
                var d = t?.GetElementType() as TypeDefinition;
                return d != null && ownTypes.Contains(d) ? d : null;
            }
            void Touch(TypeReference reference)
            {
                if (reference is GenericInstanceType g) foreach (var a in g.GenericArguments) Touch(a);
                var type = Own(reference);
                if (type == null) return;
                foreach (var m in type.Methods)
                    // Compiler-made types hold the body of async methods, iterators and lambdas.
                    if (m.Name == ".cctor" || m.Name == "MoveNext" && type.Name.StartsWith("<")) Add(m);
            }

            foreach (var m in start) Add(m);
            while (queue.Count > 0)
            {
                var method = queue.Dequeue();
                if (!method.HasBody) continue;
                foreach (var i in method.Body.Instructions)
                {
                    if (i.Operand is MethodReference call)
                    {
                        Touch(call.DeclaringType);
                        var target = call.GetElementMethod();
                        if (call is GenericInstanceMethod generic)
                            foreach (var a in generic.GenericArguments)
                            {
                                Touch(a);
                                // For example GetWindow<T>() makes Unity run T's events.
                                if (Own(a) is TypeDefinition own) foreach (var m in own.Methods) if (UnityEvents.Contains(m.Name)) Add(m);
                            }
                        if (Own(call.DeclaringType) == null) continue;
                        // Also covers overrides and interface calls.
                        foreach (var m in byToken[target.Name]) if (m.Parameters.Count == target.Parameters.Count && (m.DeclaringType == Own(call.DeclaringType) || m.IsVirtual)) Add(m);
                    }
                    else if (i.Operand is FieldReference field) Touch(field.DeclaringType);
                    else if (i.Operand is TypeReference type) Touch(type);
                }
            }
            return reached;
        }

        /// <summary>
        /// Follows one method's values far enough to write down the programs it starts.
        /// Parts only known at run time are shown as {name}.
        /// </summary>
        class CommandReader
        {
            readonly MethodDefinition _method;
            readonly List<string> _commands;
            readonly Dictionary<string, object> _memory = new Dictionary<string, object>();
            List<object> _stack = new List<object>();
            string _file, _arguments;

            public CommandReader(MethodDefinition method, List<string> commands) { _method = method; _commands = commands; }

            public void Run()
            {
                var waiting = new Dictionary<Instruction, List<object>>();
                bool alive = true;
                foreach (var i in _method.Body.Instructions)
                {
                    if (waiting.TryGetValue(i, out var other)) _stack = alive ? Merge(_stack, other) : other;
                    else if (!alive) _stack = new List<object>();
                    alive = true;

                    Step(i);

                    var targets = i.Operand is Instruction one ? new[] { one } : i.Operand as Instruction[];
                    if (targets != null)
                        foreach (var t in targets) if (t.Offset > i.Offset && !waiting.ContainsKey(t)) waiting[t] = new List<object>(_stack);
                    var flow = i.OpCode.FlowControl;
                    if (flow == FlowControl.Branch || flow == FlowControl.Return || flow == FlowControl.Throw) alive = false;
                }
                Flush();
            }

            static List<object> Merge(List<object> a, List<object> b)
            {
                if (a.Count != b.Count) return a.Count > b.Count ? a : b;
                return a.Select((x, n) => Show(x) == Show(b[n]) ? x : Show(x) + " | " + Show(b[n])).ToList();
            }

            void Push(object v) => _stack.Add(v);
            object Pop()
            {
                if (_stack.Count == 0) return "{?}";
                var v = _stack[_stack.Count - 1];
                _stack.RemoveAt(_stack.Count - 1);
                return v;
            }

            static string Show(object v) => v is List<object> list ? string.Concat(list.Select(Show)) : (string)v ?? "";
            static string Name(string raw)
            {
                var m = Regex.Match(raw, @"^<(\w+)>");
                return "{" + (m.Success ? m.Groups[1].Value : raw.StartsWith("<") ? "..." : raw) + "}";
            }
            object Recall(string key, string name) => _memory.TryGetValue(key, out var v) ? v : Name(name);

            void Step(Instruction i)
            {
                switch (i.OpCode.Code)
                {
                    case Code.Ldstr: Push(i.Operand); return;
                    case Code.Dup: { var v = Pop(); Push(v); Push(v); return; }
                    case Code.Ldloc_0: case Code.Ldloc_1: case Code.Ldloc_2: case Code.Ldloc_3:
                        Push(Recall("loc" + (i.OpCode.Code - Code.Ldloc_0), "value")); return;
                    case Code.Stloc_0: case Code.Stloc_1: case Code.Stloc_2: case Code.Stloc_3:
                        _memory["loc" + (i.OpCode.Code - Code.Stloc_0)] = Pop(); return;
                    case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloca: case Code.Ldloca_S:
                        Push(Recall("loc" + ((VariableDefinition)i.Operand).Index, "value")); return;
                    case Code.Stloc: case Code.Stloc_S: _memory["loc" + ((VariableDefinition)i.Operand).Index] = Pop(); return;
                    case Code.Ldarg_0: case Code.Ldarg_1: case Code.Ldarg_2: case Code.Ldarg_3:
                    {
                        int n = i.OpCode.Code - Code.Ldarg_0 - (_method.HasThis ? 1 : 0);
                        Push(n >= 0 && n < _method.Parameters.Count ? Name(_method.Parameters[n].Name) : "{this}");
                        return;
                    }
                    case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarga: case Code.Ldarga_S: Push(Name(((ParameterDefinition)i.Operand).Name)); return;
                    case Code.Ldfld: case Code.Ldflda: Pop(); Push(Recall("fld" + ((FieldReference)i.Operand).Name, ((FieldReference)i.Operand).Name)); return;
                    case Code.Ldsfld: case Code.Ldsflda: Push(Recall("fld" + ((FieldReference)i.Operand).Name, ((FieldReference)i.Operand).Name)); return;
                    case Code.Stfld: { var v = Pop(); Pop(); _memory["fld" + ((FieldReference)i.Operand).Name] = v; return; }
                    case Code.Stsfld: _memory["fld" + ((FieldReference)i.Operand).Name] = Pop(); return;
                    case Code.Newarr: Pop(); Push(new List<object>()); return;
                    case Code.Stelem_Ref: case Code.Stelem_Any: { var v = Pop(); Pop(); (Pop() as List<object>)?.Add(v); return; }
                    case Code.Box: case Code.Castclass: case Code.Unbox_Any: case Code.Isinst: return;
                    case Code.Call: case Code.Callvirt: case Code.Newobj: Call((MethodReference)i.Operand, i.OpCode.Code == Code.Newobj); return;
                }
                for (int n = Pops(i.OpCode.StackBehaviourPop); n > 0; n--) Pop();
                for (int n = Pushes(i.OpCode.StackBehaviourPush); n > 0; n--) Push(i.Operand is ValueType ? i.Operand.ToString() : "{?}");
            }

            void Call(MethodReference call, bool isNew)
            {
                var args = new object[call.Parameters.Count];
                for (int n = args.Length - 1; n >= 0; n--) args[n] = Pop();
                object self = call.HasThis && !isNew ? Pop() : null;
                object result = Result(call, self, args);
                if (isNew || call.ReturnType.FullName != "System.Void") Push(result);
            }

            object Result(MethodReference call, object self, object[] args)
            {
                string type = call.DeclaringType.Name;
                if (type == "String")
                {
                    if (call.Name == "Concat") return string.Concat(args.Select(Show));
                    if (call.Name == "Format") return Format(args);
                    if (call.Name == "Join") return string.Join(Show(args[0]), args.Skip(1).SelectMany(a => a as List<object> ?? new List<object> { a }).Select(Show));
                    if (self != null && call.ReturnType.Name == "String") return self; // Replace, Trim and so on.
                }
                if (type == "Path" && call.Name == "Combine") return string.Join("/", args.SelectMany(a => a as List<object> ?? new List<object> { a }).Select(Show));
                if (type == "ProcessStartInfo")
                {
                    if (call.Name == ".ctor" && args.Length > 0) { SetFile(args[0]); if (args.Length > 1) _arguments = Show(args[1]); }
                    else if (call.Name == "set_FileName") SetFile(args[0]);
                    else if (call.Name == "set_Arguments") _arguments = Show(args[0]);
                    else if (call.Name == "get_FileName" && _file != null) return _file;
                    else if (call.Name == "get_Arguments" && _arguments != null) return _arguments;
                }
                if (type == "Process" && call.Name == "Start" && args.Length > 0 && call.Parameters[0].ParameterType.Name == "String")
                {
                    SetFile(args[0]);
                    if (args.Length > 1) _arguments = Show(args[1]);
                    Flush();
                }
                string name = call.Name == ".ctor" ? type : Regex.Replace(call.Name, "^get_", "");
                // A helper such as Escape(path): keep what went in, but show that it was changed.
                if (args.Length == 1 && call.Parameters[0].ParameterType.Name == "String" && call.ReturnType.Name == "String")
                {
                    string inner = Show(args[0]);
                    return "{" + name + "(" + (inner.StartsWith("{") && inner.EndsWith("}") ? inner.Substring(1, inner.Length - 2) : "\"" + inner + "\"") + ")}";
                }
                return Name(name);
            }

            static string Format(object[] args)
            {
                var values = args.Skip(1).SelectMany(a => a as List<object> ?? new List<object> { a }).Select(Show).ToList();
                return Regex.Replace(Show(args[0]), @"\{(\d+)[^}]*\}", m => int.TryParse(m.Groups[1].Value, out int n) && n < values.Count ? values[n] : m.Value);
            }

            void SetFile(object file)
            {
                if (_file != null) Flush();
                _file = Show(file);
            }

            void Flush()
            {
                if (_file == null && _arguments == null) return;
                string owner = _method.DeclaringType.Name.StartsWith("<") ? Name(_method.DeclaringType.Name).Trim('{', '}') : _method.Name;
                if (owner == ".cctor" || owner == ".ctor" || owner == "...") owner = _method.DeclaringType.Name.StartsWith("<") ? _method.DeclaringType.DeclaringType?.Name ?? "code" : _method.DeclaringType.Name;
                string command = Regex.Replace($"{owner}: {_file ?? "{program}"} {_arguments}", @"\s+", " ").Trim();
                if (command.Length > 400) command = command.Substring(0, 400) + "...";
                if (!_commands.Contains(command)) _commands.Add(command);
                _file = _arguments = null;
            }

            static int Pops(StackBehaviour b)
            {
                switch (b)
                {
                    case StackBehaviour.Pop1: case StackBehaviour.Popi: case StackBehaviour.Popref: return 1;
                    case StackBehaviour.Pop1_pop1: case StackBehaviour.Popi_pop1: case StackBehaviour.Popi_popi: case StackBehaviour.Popi_popi8:
                    case StackBehaviour.Popi_popr4: case StackBehaviour.Popi_popr8: case StackBehaviour.Popref_pop1: case StackBehaviour.Popref_popi: return 2;
                    case StackBehaviour.Popi_popi_popi: case StackBehaviour.Popref_popi_popi: case StackBehaviour.Popref_popi_popi8:
                    case StackBehaviour.Popref_popi_popr4: case StackBehaviour.Popref_popi_popr8: case StackBehaviour.Popref_popi_popref: return 3;
                    default: return 0;
                }
            }

            static int Pushes(StackBehaviour b) => b == StackBehaviour.Push0 || b == StackBehaviour.Varpush ? 0 : b == StackBehaviour.Push1_push1 ? 2 : 1;
        }
    }
}
