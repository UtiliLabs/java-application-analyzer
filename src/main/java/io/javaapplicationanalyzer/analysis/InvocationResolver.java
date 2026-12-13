package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Run-owned common invocation declaration resolver. Produces static candidates,
 * not proofs of dynamic dispatch or execution. No flow, framework or report dependency. */
final class InvocationResolver {
    private final JavaDeclarationIndex index;
    private final DeclaredTypeResolver declaredTypes;
    private final ResolutionLimits limits;
    final FieldConstants fieldConstants=new FieldConstants();
    private final Map<Type,Map<String,String>> ownerVariables=new IdentityHashMap<>();
    private final Map<MethodTree,Map<String,String>> methodVariables=new IdentityHashMap<>();
    private TypeHierarchy hierarchy;
    private InvocationApplicability applicability;
    private RuntimeTypeRelations runtimeTypes;
    private final Map<List<Object>,Optional<ObjectLayoutIndex.Slot>> fieldCache=new LinkedHashMap<List<Object>,Optional<ObjectLayoutIndex.Slot>>(64,0.75f,true){
        @Override protected boolean removeEldestEntry(Map.Entry<List<Object>,Optional<ObjectLayoutIndex.Slot>> eldest){return size()>512;}
    };
    private static final int DISPATCH_CACHE_LIMIT=128;
    // Per-analysis LRU: the static hierarchy and declaration signatures are immutable.
    // The key is a receiver/declaration identity pair, never a displayed type name.
    private final Map<DispatchKey,Dispatch> dispatchCache=new LinkedHashMap<DispatchKey,Dispatch>(64,0.75f,true){
        @Override protected boolean removeEldestEntry(Map.Entry<DispatchKey,Dispatch> eldest){return size()>DISPATCH_CACHE_LIMIT;}
    };
    private static final class DispatchKey {
        final Type receiver; final MethodTree declaration;
        DispatchKey(Type receiver,MethodTree declaration){this.receiver=receiver;this.declaration=declaration;}
        @Override public int hashCode(){return 31*System.identityHashCode(receiver)+System.identityHashCode(declaration);}
        @Override public boolean equals(Object other){return other instanceof DispatchKey&&receiver==((DispatchKey)other).receiver&&declaration==((DispatchKey)other).declaration;}
    }
    void bindHierarchy(TypeHierarchy hierarchy){if(this.hierarchy!=null)throw new IllegalStateException("hierarchy already bound");this.hierarchy=Objects.requireNonNull(hierarchy);this.runtimeTypes=new RuntimeTypeRelations(index,hierarchy,this);this.applicability=new InvocationApplicability(runtimeTypes,this);}
    InvocationResolver(JavaDeclarationIndex index,DeclaredTypeResolver declaredTypes,ResolutionLimits limits){this.index=Objects.requireNonNull(index);this.declaredTypes=Objects.requireNonNull(declaredTypes);this.limits=Objects.requireNonNull(limits);}
    RuntimeTypeRelations runtimeTypes(){return runtimeTypes;}
    CaptureTypes.Bounds captureBounds(String type){return declaredTypes.captures.get(type);}
    private String readUpper(String type){
        Set<String> seen=new HashSet<>();CaptureTypes.Bounds bound;
        while((bound=captureBounds(type))!=null){if(seen.size()>=32||!seen.add(type))return null;type=bound.upper;}
        return type;
    }
    private String captured(Type caller,ExpressionTree expression,String type,ResolutionBudget budget){
        List<String> args=DeclaredTypeResolver.typeArguments(type);if(args==null||args.stream().noneMatch(a->a.startsWith("?")))return type;
        Map<String,String> uses=budget.captures.computeIfAbsent(PathValueSemantics.unwrap(expression),e->new HashMap<>());
        if(!uses.containsKey(type))uses.put(type,declaredTypes.captures.convert(this,caller,type));
        return uses.get(type);
    }
    boolean knownType(Type owner,String type){return runtimeTypes.known(owner.u,type);}
    boolean knownImport(Type owner,ImportTree syntax){
        String name=syntax.getQualifiedIdentifier().toString();
        if(syntax.isStatic()){
            int dot=name.lastIndexOf('.');
            return dot>0&&knownType(owner,name.substring(0,dot));
        }
        if(name.endsWith(".*")){
            String pkg=name.substring(0,name.length()-1);
            return owner.u.knownExternal.stream().anyMatch(type->type.startsWith(pkg)&&type.indexOf('.',pkg.length())<0)
                    ||index.types().stream().anyMatch(type->index.visible(owner.u,type.u)&&(type.u.pkg+".").equals(pkg));
        }
        return knownType(owner,name)||owner.u.known.contains(name);
    }
    Type constantOwner(Type caller,ExpressionTree qualifier,Map<String,String> locals,String name){
        return constantOwner(caller,qualifier,locals::containsKey,name);
    }
    Type constantOwner(Type caller,ExpressionTree qualifier,java.util.function.Predicate<String> shadowed,String name){
        ExpressionTree site=PathValueSemantics.unwrap(qualifier);
        if(!(site instanceof IdentifierTree||site instanceof MemberSelectTree))return null;
        String text=site.toString(),first=text.split("[.]",2)[0];
        if(shadowed.test(first)||first.equals("this")||first.equals("super"))return null;
        Type owner=uniqueType(caller,lexicalType(caller,text));
        Set<Type> visited=Collections.newSetFromMap(new IdentityHashMap<>());
        while(owner!=null&&visited.size()<32&&visited.add(owner)){
            for(VariableTree field:owner.fields)if(field.getName().equals(name)&&fieldConstants.of(owner).containsKey(name))
                return ObjectLayoutIndex.accessible(owner,caller,field.getModifiers().getFlags())||owner.c.getKind()==Tree.Kind.INTERFACE?owner:null;
            if(owner.fields.stream().anyMatch(field->field.getName().equals(name)))return null;
            Tree parent=owner.c.getExtendsClause();
            owner=parent==null?null:uniqueType(owner,lexicalType(owner,parent.toString()));
        }
        return null;
    }
    private List<Type> scopedTypes(Unit unit,String name){return index.lookup(unit,TypeEnvironment.raw(name));}
    Type uniqueType(Type scope,String name){List<Type> matches=scopedTypes(scope.u,name);return matches.size()==1?matches.get(0):null;}
    boolean validOwner(Type owner,Map<String,String> bindings){return TypeEnvironment.validOwner(this,runtimeTypes,owner,bindings);}
    /** 스칼라 변환에 사용하는 선언 타입을 동일한 소스 문맥에서 해석한다. */
    String scalarDeclaration(Type owner,String syntax){
        return syntax==null?null:runtimeTypes.scalarDeclaration(owner.u,lexicalType(owner,syntax));
    }
    String resolveType(Type owner,String syntax,Map<String,String> bindings){
        String resolved=declaredTypes.resolve(owner.u,syntax,bindings,0);
        if(resolved!=null)return resolved;
        String substituted=TypeEnvironment.substitute(syntax,bindings);
        if(substituted==null||substituted.contains("<"))return null;
        return lexicalType(owner,substituted);
    }
    Map<String,String> ownerBindings(Type t,Map<String,String> receivers){Map<String,String> bindings=TypeEnvironment.owner(t,receivers.getOrDefault("this",t.fq));return bindings==null?Collections.emptyMap():bindings;}
    Map<String,String> declarationOwnerVariables(Type owner){
        if(owner.c.getTypeParameters().isEmpty())return Collections.emptyMap();
        return ownerVariables.computeIfAbsent(owner,k->declaredTypes.captures.declarations(this,owner,owner.c.getTypeParameters(),Collections.emptyMap()));
    }
    Map<String,String> declarationVariables(Type owner,MethodTree method){
        Map<String,String> outer=declarationOwnerVariables(owner);
        if(method.getTypeParameters().isEmpty())return outer;
        return methodVariables.computeIfAbsent(method,k->{
            Map<String,String> symbols=new LinkedHashMap<>(outer);
            symbols.putAll(declaredTypes.captures.declarations(this,owner,method.getTypeParameters(),outer));
            return Collections.unmodifiableMap(symbols);
        });
    }
    /** 선언 선택 후에만 슬롯과 호출 프레임에 들어갈 구체 인자를 적용한다. */
    Target instantiate(Target selected,Type caller,MethodTree method,Map<String,String> receivers,Map<String,String> bindings){
        if(selected==null||bindings.isEmpty())return selected;
        Map<String,String> replacements=runtimeArguments(caller,method,receivers,bindings);
        if(replacements.isEmpty())return selected;
        return new Target(selected.type,selected.method,substitute(selected.types,replacements),substitute(selected.ownerTypes,replacements),
                selected.unresolved,substitute(selected.invocationTypes,replacements),selected.phase,substitute(selected.binding,replacements));
    }
    Map<String,String> runtimeArguments(Type caller,MethodTree method,Map<String,String> receivers,Map<String,String> bindings){
        if(bindings.isEmpty())return Collections.emptyMap();
        Map<String,String> replacements=new LinkedHashMap<>();
        Map<String,String> actualOwner=ownerBindings(caller,receivers);
        declarationOwnerVariables(caller).forEach((name,symbol)->{
            String actual=actualOwner.get(name);
            if(CaptureTypes.token(symbol)&&actual!=null&&!actual.equals(symbol))replacements.put(symbol,actual);
        });
        declarationVariables(caller,method).forEach((name,symbol)->{
            String actual=bindings.get(name);
            if(CaptureTypes.token(symbol)&&actual!=null&&!actual.equals(symbol))replacements.putIfAbsent(symbol,actual);
        });
        return replacements;
    }
    static InvocationApplicability.Binding substitute(InvocationApplicability.Binding binding,Map<String,String> replacements){
        return binding==null?null:new InvocationApplicability.Binding(substitute(binding.operandTypes,replacements),substitute(binding.packedArray,replacements));
    }
    static String substitute(String type,Map<String,String> replacements){
        if(type==null||type.indexOf('#')<0)return type;
        // 치환으로 삽입된 실제 인자를 다시 해석하지 않는다.
        StringBuilder out=new StringBuilder();
        int from=0;
        while(true){
            int start=type.indexOf('#',from),end=start<0?-1:type.indexOf('#',start+1);
            if(end<0)return out.append(type,from,type.length()).toString();
            String symbol=type.substring(start,end+1);
            out.append(type,from,start).append(replacements.getOrDefault(symbol,symbol));
            from=end+1;
        }
    }
    private static List<String> substitute(List<String> types,Map<String,String> replacements){
        if(types==null)return null;
        List<String> result=new ArrayList<>(types.size());
        for(String type:types)result.add(substitute(type,replacements));
        return Collections.unmodifiableList(result);
    }
    static Map<String,String> substitute(Map<String,String> types,Map<String,String> replacements){
        Map<String,String> result=new LinkedHashMap<>();
        types.forEach((name,type)->result.put(name,substitute(type,replacements)));
        return Collections.unmodifiableMap(result);
    }
    String returnType(Target target){return target.method.getReturnType()==null?null:resolveType(target.type,target.method.getReturnType().toString(),target.types);}
    private static String variableType(VariableTree v){return v.getType()==null?"<unresolved-local-type>":v.getType().toString();}
    /** 단일 정적 후보의 메서드 선언. 실행 가능한 객체를 만들지 않는다. */
    static final class Target {
        final Type type; final MethodTree method; final Map<String,String> types,ownerTypes; final boolean unresolved; final List<String> invocationTypes; final int phase;
        final InvocationApplicability.Binding binding;
        Target(Type type,MethodTree method){this(type,method,Collections.emptyMap());}
        Target(Type type,MethodTree method,Map<String,String> types){this(type,method,types,false);}
        Target(Type type,MethodTree method,Map<String,String> types,boolean unresolved){this(type,method,types,types,unresolved);}
        Target(Type type,MethodTree method,Map<String,String> types,Map<String,String> ownerTypes,boolean unresolved){
            this(type,method,Collections.unmodifiableMap(new LinkedHashMap<>(types)),
                    Collections.unmodifiableMap(new LinkedHashMap<>(ownerTypes)),unresolved,null,-1,null);
        }
        private Target(Type type,MethodTree method,Map<String,String> types,Map<String,String> ownerTypes,boolean unresolved,
                       List<String> invocationTypes,int phase,InvocationApplicability.Binding binding){
            this.type=type;this.method=method;this.types=types;this.ownerTypes=ownerTypes;this.unresolved=unresolved;
            this.invocationTypes=invocationTypes;this.phase=phase;this.binding=binding;
        }
        Target withPhase(int value){return new Target(type,method,types,ownerTypes,unresolved,invocationTypes,value,binding);}
        Target withInvocationTypes(List<String> actual){
            return new Target(type,method,types,ownerTypes,unresolved,Collections.unmodifiableList(new ArrayList<>(actual)),phase,binding);
        }
        /** 선언을 선택한 단계의 인자 변환을 보존한다. 해석이 불확실한 후보의 변환은 비워 둔다. */
        Target selected(int phase,InvocationApplicability.Binding binding){
            return new Target(type,method,types,ownerTypes,unresolved,invocationTypes,phase,Objects.requireNonNull(binding));
        }
    }
    /** 정적 후보를 제한적으로 찾는다. 동명 타입 및 동일 인자수 오버로드는 임의 선택하지 않는다. */
    Target target(Type t,MethodInvocationTree call,Map<String,String> receivers){return target(t,call,receivers,null);}
    /** 수신 변수와 정적 타입을 구분하며 명시된 인자 수 후보만 연결한다. */
    Target target(Type t,MethodInvocationTree call,Map<String,String> receivers,java.util.function.Consumer<String> diagnostic){return target(t,call,receivers,diagnostic,0,true);}
    private static final class ResolutionBudget {
        int remaining=1024;
        final Map<ExpressionTree,Map<String,String>> captures=new IdentityHashMap<>();
        java.util.function.Predicate<String> typeShadowed=name->false;
        Map<String,String> typeVariables=Collections.emptyMap();
        java.util.function.Function<ExpressionTree,Integer> intConstant=IntegralRange::intConstant;
        java.util.function.Predicate<ExpressionTree> nonConstantIntegral=expression->IntegralSemantics.nonConstant(expression,name->false);
        MethodLexicalIndex lexical;
        boolean exhausted;
        ResolutionBudget(){}
        ResolutionBudget(Map<String,String> variables,MethodLexicalIndex lexical){
            this.lexical=lexical;
            typeVariables=variables;
            typeShadowed=lexical::typeShadowed;
            intConstant=lexical::intConstant;
            nonConstantIntegral=lexical::nonConstantIntegral;
        }
        boolean take(){if(remaining<=0){exhausted=true;return false;}remaining--;return true;}
    }
    private Map<String,String> expressionBindings(Type caller,Map<String,String> receivers,ResolutionBudget budget){
        Map<String,String> owner=ownerBindings(caller,receivers);
        if(budget.typeVariables.isEmpty())return owner;
        Map<String,String> bindings=new LinkedHashMap<>(owner);
        bindings.putAll(budget.typeVariables);
        return bindings;
    }
    /** Resolve assignment contexts from the shared method syntax and type
     * layout, without accessing framework evidence or origin values. */
    Target contextualTarget(Type owner,MethodTree method,MethodShape shape,MethodInvocationTree site,Map<String,String> receivers,Map<String,String> typeBindings,
                            MethodLexicalIndex lexical,
                            java.util.function.Consumer<String> diagnostic){
        ResolutionBudget budget=new ResolutionBudget(typeBindings,lexical);
        return contextualTarget(owner,method,shape,site,receivers,typeBindings,diagnostic,0,budget);
    }
    private Target contextualTarget(Type owner,MethodTree method,MethodShape shape,MethodInvocationTree site,Map<String,String> receivers,Map<String,String> typeBindings,
                            java.util.function.Consumer<String> diagnostic,int depth,ResolutionBudget budget){
        if(depth>24||!budget.take())return null;
        String expected=expressionTarget(owner,method,shape,site,receivers,typeBindings,depth,budget);
        return target(owner,site,receivers,diagnostic,depth,true,expected,budget);
    }

    /** 목표 타입은 외부 대입 또는 선택된 호출의 선언에서만 얻는다. */
    private String expressionTarget(Type owner,MethodTree method,MethodShape shape,ExpressionTree site,
            Map<String,String> receivers,Map<String,String> bindings,int depth,ResolutionBudget budget){
        if(depth>24||!budget.take())return null;
        if(depth>0&&budget.lexical!=null)receivers=budget.lexical.atOr(site,receivers);
        String expected=assignmentTarget(owner,method,shape,site,receivers,bindings,depth,budget);
        if(expected!=null)return expected;
        SwitchExpressionTree outerSwitch=shape.enclosingValueSwitch(site);
        if(outerSwitch!=null)return expressionTarget(owner,method,shape,outerSwitch,receivers,bindings,depth+1,budget);
        MethodShape.ArgumentContext argument=shape.argumentContext(site);
        if(argument==null)return null;
        InvocationApplicability.Binding binding;
        if(argument.call instanceof MethodInvocationTree){
            Target outer=contextualTarget(owner,method,shape,(MethodInvocationTree)argument.call,receivers,bindings,null,depth+1,budget);
            binding=outer==null?null:outer.binding;
        }else {
            Creation outer=construction(owner,method,shape,(NewClassTree)argument.call,receivers,bindings,depth+1,budget);
            binding=outer==null?null:outer.selection.binding;
        }
        return binding==null||argument.index>=binding.operandTypes.size()?null:binding.operandTypes.get(argument.index);
    }

    /** 대입 문맥에서 확인된 타입만 다형 호출과 생성자의 목표 타입으로 사용한다. */
    private String assignmentTarget(Type owner,MethodTree method,MethodShape shape,ExpressionTree site,
            Map<String,String> receivers,Map<String,String> bindings,int depth,ResolutionBudget budget){
        Tree context=shape.assignmentContext(site);
        String syntax=null;
        if(context instanceof VariableTree)syntax=variableType((VariableTree)context);
        else if(context instanceof ReturnTree&&method.getReturnType()!=null)syntax=method.getReturnType().toString();
        else if(context instanceof AssignmentTree)syntax=argumentType(owner,((AssignmentTree)context).getVariable(),receivers,depth+1,null,budget);
        String type=syntax==null?null:resolveType(owner,syntax,bindings);
        return type!=null&&!type.startsWith("<")&&!type.equals("var")&&!type.equals("void")&&runtimeTypes.known(owner.u,type)?type:null;
    }
    Target contextualTarget(Type t,MethodInvocationTree call,Map<String,String> receivers,java.util.function.Consumer<String> diagnostic,String expectedReturn){
        return target(t,call,receivers,diagnostic,0,true,expectedReturn,new ResolutionBudget());
    }
    private Target target(Type t,MethodInvocationTree call,Map<String,String> receivers,java.util.function.Consumer<String> diagnostic,int depth,boolean allowUnprovenSole){
        return target(t,call,receivers,diagnostic,depth,allowUnprovenSole,null,new ResolutionBudget());
    }
    private Target target(Type t,MethodInvocationTree call,Map<String,String> receivers,java.util.function.Consumer<String> diagnostic,int depth,boolean allowUnprovenSole,String expectedReturn,ResolutionBudget budget){
        if(depth>24||!budget.take())return null;
        ExpressionTree selector=call.getMethodSelect();Type owner=t;String name;boolean staticOnly=false;String receiverType=receivers.getOrDefault("this",t.fq);
        if(selector instanceof IdentifierTree)name=selector.toString();else if(selector instanceof MemberSelectTree){MemberSelectTree member=(MemberSelectTree)selector;name=member.getIdentifier().toString();String receiver=PathValueSemantics.unwrap(member.getExpression()).toString();if(receiver.equals("super")){
            Tree parent=t.c.getExtendsClause();if(parent==null)return null;receiverType=resolveType(t,parent.toString(),ownerBindings(t,receivers));if(receiverType==null)return null;List<Type> parents=scopedTypes(t.u,receiverType);if(parents.size()!=1)return null;owner=parents.get(0);
        }else if(!receiver.equals("this")){
            ExpressionTree expression=PathValueSemantics.unwrap(member.getExpression());
            String ty=argumentType(t,expression,receivers,depth+1,null,budget);
            // Only a syntactic qualified name can denote a static type; never
            // reinterpret an evaluated expression or a shadowing local as one.
            if(ty==null){
                if(!(expression instanceof IdentifierTree||expression instanceof MemberSelectTree)||receivers.containsKey(receiver))return null;
                String root=receiver.split("[.]",2)[0];if(receivers.containsKey(root)||budget.typeShadowed.test(root))return null;
                ty=lexicalType(t,receiver);staticOnly=true;
            }
            ty=readUpper(captured(t,expression,ty,budget));if(ty==null)return null;
            List<String> bounds=TypeEnvironment.intersection(ty);
            if(bounds.isEmpty()){List<Type> choices=scopedTypes(t.u,ty);if(choices.size()!=1)return null;owner=choices.get(0);}else owner=null;
            receiverType=ty;
        }}else return null;
        List<Target> choices=new ArrayList<>();Map<Target,String> uses=new IdentityHashMap<>();
        List<String> bounds=owner==null?TypeEnvironment.intersection(receiverType):Collections.singletonList(receiverType);
        int[] visited={0};
        for(String bound:bounds){
            Type root=owner==null?uniqueType(t,bound):owner;
            if(root==null)return null; // unknown bound may introduce a competing overload
            List<Target> found=methodChoices(root,t,name,call.getArguments().size(),staticOnly,new HashSet<Type>(),0,visited,root);
            if(found==null){if(diagnostic!=null)diagnostic.accept("상속 호출 선언 미해결: "+name);return null;}
            for(Target candidate:found){
                String use=candidate.type==root?bound:TypeEnvironment.project(this,root,bound,candidate.type);
                Target duplicate=null;for(Target old:choices)if(old.type==candidate.type&&old.method==candidate.method){duplicate=old;break;}
                if(duplicate!=null){if(!Objects.equals(uses.get(duplicate),use))return null;continue;}
                choices.add(candidate);uses.put(candidate,use);
            }
        }
        List<String> actual=new ArrayList<>();for(ExpressionTree argument:call.getArguments())actual.add(captured(t,argument,argumentType(t,argument,receivers,depth+1,null,budget),budget));
        List<String> explicit=new ArrayList<>();
        for(Tree argument:call.getTypeArguments()){String value=resolveType(t,argument.toString(),expressionBindings(t,receivers,budget));if(value==null)return null;explicit.add(value);}
        Target selected=null;
        // Resolve the declaration and the poly argument context independently in each
        // invocation phase. In particular, equal-arity varargs may denote either
        // the whole array or a single element; these are not the same inference.
        for(int phase=0;phase<3;phase++){
            List<Target> specialized=new ArrayList<>();
            for(Target choice:choices){
                if(!phaseArity(choice,actual.size(),phase))continue;
                String use=uses.get(choice);
                Map<String,String> environment=TypeEnvironment.owner(choice.type,use);
                if(choice.method.getModifiers().getFlags().contains(Modifier.STATIC))environment=Collections.emptyMap();
                else if(!validOwner(choice.type,environment)){specialized.add(new Target(choice.type,choice.method,Collections.emptyMap(),true));continue;}
                Target contextual=new Target(choice.type,choice.method,environment);
                String context=choices.size()==1&&explicit.isEmpty()?expectedReturn:null;
                if(impossibleFixedArray(t,contextual,actual,phase,call.getArguments()))continue;
                Target selectedType=specialize(t,contextual,actual,explicit,context,phase,call.getArguments(),receivers,depth,budget);
                if(selectedType!=null)specialized.add(selectedType);
            }
            if(budget.exhausted){if(diagnostic!=null)diagnostic.accept("중첩 호출 타입 해석 상한 도달: "+name);return null;}
            InvocationApplicability.PhaseResult result=applicability.resolvePhase(t,mostDerived(specialized),actual,phase,allowUnprovenSole&&explicit.isEmpty());
            if(result.terminal){selected=result.target;break;}
        }
        if(selected==null&&diagnostic!=null&&!choices.isEmpty())diagnostic.accept("호출 변환 또는 오버로드 미해결: "+name);
        return selected==null?null:selected.invocationTypes==null?selected.withInvocationTypes(actual):selected;
    }
    private static boolean phaseArity(Target target,int arity,int phase){
        return phaseArity(target.method.getParameters(),arity,phase);
    }
    private static boolean phaseArity(List<VariableTree> parameters,int arity,int phase){
        int n=parameters.size();
        return phase==2?n>0&&parameters.get(n-1).isVarArgs()&&arity>=n-1:arity==n;
    }
    /** An ordinary known non-array argument cannot match a fixed varargs array. */
    private boolean impossibleFixedArray(Type caller,Target target,List<String> actual,int phase,List<? extends ExpressionTree> expressions){
        int n=target.method.getParameters().size();
        if(phase==2||n==0||!target.method.getParameters().get(n-1).isVarArgs())return false;
        if(expressions!=null&&polyArgument(expressions.get(n-1)))return false;
        String tail=actual.get(n-1);
        return tail!=null&&!InvocationApplicability.NULL_TYPE.equals(tail)&&!tail.endsWith("[]")&&runtimeTypes.known(caller.u,tail);
    }
    private Target specialize(Type caller,Target target,List<String> actual,List<String> explicit,String context,int phase,
            List<? extends ExpressionTree> expressions,Map<String,String> receivers,int depth,ResolutionBudget budget){
        boolean expanded=phase==2;
        List<String> typed=new ArrayList<>(actual);
        Map<String,String> bound=TypeEnvironment.method(this,runtimeTypes,caller,target,typed,explicit,context,expanded);
        boolean poly=expressions!=null&&expressions.stream().anyMatch(InvocationResolver::polyArgument);
        if(poly&&bound==null&&explicit.isEmpty()){
            List<String> independent=independentOperands(actual,expressions);
            bound=TypeEnvironment.method(this,runtimeTypes,caller,target,independent,explicit,context,expanded);
        }
        if(poly&&bound!=null){
            // Re-infer until the argument context and inferred types agree. Never
            // expose a partially inferred candidate as a proven overload.
            boolean stable=false;
            for(int round=0;round<4;round++){
                Target provisional=new Target(target.type,target.method,bound,target.ownerTypes,false);
                InvocationApplicability.Binding plan=applicability.bindingForPhase(provisional,actual.size(),phase);
                if(plan==null)break;
                typed=contextualOperands(caller,target.type.u,actual,expressions,plan,receivers,depth,phase,budget);
                if(typed==null)return null;
                Map<String,String> checked=TypeEnvironment.method(this,runtimeTypes,caller,target,typed,explicit,context,expanded);
                if(checked==null)break;
                if(checked.equals(bound)){stable=true;break;}
                bound=checked;
            }
            if(!stable)bound=null;
        }
        if(bound!=null&&context!=null&&!target.method.getTypeParameters().isEmpty()){
            String returned=target.method.getReturnType()==null?null:resolveType(target.type,target.method.getReturnType().toString(),bound);
            if(runtimeTypes.assignment(caller.u,context,target.type.u,returned)!=RuntimeTypeRelations.Relation.YES)bound=null;
        }
        if(bound==null){
            if(applicability.violatesDeclaredBound(caller,target,independentOperands(actual,expressions),phase))return null;
            return new Target(target.type,target.method,target.ownerTypes,true);
        }
        return new Target(target.type,target.method,bound,target.ownerTypes,false).withInvocationTypes(typed).withPhase(phase);
    }

    private static List<String> independentOperands(List<String> actual,List<? extends ExpressionTree> expressions){
        if(expressions==null)return actual;
        List<String> independent=new ArrayList<>(actual);
        for(int i=0;i<independent.size();i++)if(polyArgument(expressions.get(i)))independent.set(i,null);
        return independent;
    }

    /** 명시·암묵 생성자와 메서드에서 선택 후보의 동일한 인자 변환을 확인한다. */
    private List<String> contextualOperands(Type caller,Unit formalScope,List<String> actual,List<? extends ExpressionTree> expressions,
            InvocationApplicability.Binding plan,Map<String,String> receivers,int depth,int phase,ResolutionBudget budget){
        List<String> typed=actual;
        for(int i=0;i<actual.size();i++)if(polyArgument(expressions.get(i))){
            if(typed==actual)typed=new ArrayList<>(actual);
            ExpressionTree operand=expressions.get(i);
            String formal=plan.operandTypes.get(i);
            ExpressionTree unwrapped=PathValueSemantics.unwrap(operand);
            if(unwrapped instanceof SwitchExpressionTree){
                RuntimeTypeRelations.Relation relation=switchConversion(caller,(SwitchExpressionTree)unwrapped,
                        formalScope,formal,receivers,depth+1,phase,budget);
                if(relation==RuntimeTypeRelations.Relation.NO)return null;
                typed.set(i,relation==RuntimeTypeRelations.Relation.YES?formal:null);
                continue;
            }
            String type=argumentType(caller,operand,receivers,depth+1,formal,budget);
            if(type==null&&unwrapped instanceof ConditionalExpressionTree
                    &&rejectConditional(caller,formalScope,operand,formal,receivers,depth+1,budget))return null;
            if(type==null&&unwrapped instanceof NewClassTree){
                String raw=creationName(caller,(NewClassTree)unwrapped,receivers,budget);
                if(applicability.conversion(caller.u,raw,formalScope,TypeEnvironment.raw(formal),phase!=0)
                        ==RuntimeTypeRelations.Relation.NO)return null;
            }
            typed.set(i,captured(caller,operand,type,budget));
        }
        return typed;
    }
    /** 하나의 조건식 팔도 대입 변환을 할 수 없으면 해당 호출 후보는 적용되지 않는다. */
    private boolean rejectConditional(Type caller,Unit formalScope,ExpressionTree operand,String formal,Map<String,String> receivers,int depth,ResolutionBudget budget){
        if(depth>24||!budget.take())return false;
        ConditionalExpressionTree choice=(ConditionalExpressionTree)PathValueSemantics.unwrap(operand);
        String left=argumentType(caller,choice.getTrueExpression(),receivers,depth+1,null,budget);
        String right=argumentType(caller,choice.getFalseExpression(),receivers,depth+1,null,budget);
        return referenceConditional(caller.u,left,right)
                &&(incompatible(caller.u,left,formalScope,formal)||incompatible(caller.u,right,formalScope,formal));
    }
    private boolean incompatible(Unit actualScope,String actual,Unit formalScope,String formal){
        return InvocationApplicability.NULL_TYPE.equals(actual)?RuntimeTypeRelations.primitive(formal)
                :runtimeTypes.assignment(formalScope,formal,actualScope,actual)==RuntimeTypeRelations.Relation.NO;
    }
    private String conditionalPrimitive(Unit scope,String type){
        return RuntimeTypeRelations.primitive(type)?type:ScalarConversion.primitive(runtimeTypes.scalarDeclaration(scope,type));
    }
    private boolean referenceConditional(Unit scope,String left,String right){
        if(left==null||right==null)return false;
        String a=conditionalPrimitive(scope,left),b=conditionalPrimitive(scope,right);
        return a==null||b==null||"boolean".equals(a)!="boolean".equals(b);
    }
    private List<String> argumentTypes(Type caller,List<? extends ExpressionTree> expressions,Map<String,String> receivers,ResolutionBudget budget){
        List<String> actual=new ArrayList<>();
        for(ExpressionTree e:expressions)actual.add(captured(caller,e,argumentType(caller,e,receivers,0,null,budget),budget));
        return actual;
    }
    Target resolveConstructors(Type caller,List<Target> candidates,List<? extends ExpressionTree> operands,Map<String,String> receivers,
            List<String> explicit,Map<String,String> variables,MethodLexicalIndex lexical){
        ResolutionBudget budget=new ResolutionBudget(variables,lexical);
        List<String> actual=argumentTypes(caller,operands,receivers,budget);
        for(int phase=0;phase<3;phase++){
            List<Target> specialized=new ArrayList<>();
            for(Target target:candidates)if(phaseArity(target,actual.size(),phase)&&!impossibleFixedArray(caller,target,actual,phase,operands)){
                Target selectedType=specialize(caller,target,actual,explicit,null,phase,operands,receivers,0,budget);
                if(selectedType!=null)specialized.add(selectedType);
            }
            if(budget.exhausted)return null;
            InvocationApplicability.PhaseResult result=applicability.resolvePhase(caller,specialized,actual,phase,false);
            if(result.terminal)return result.target;
        }
        return null;
    }
    InvocationApplicability.Binding implicitConstructorBinding(Type caller,Type owner,List<? extends ExpressionTree> operands,Map<String,String> receivers,
            List<String> formals,boolean variable,Map<String,String> variables,MethodLexicalIndex lexical){
        ResolutionBudget budget=new ResolutionBudget(variables,lexical);
        List<String> actual=argumentTypes(caller,operands,receivers,budget);
        return implicitBinding(caller,owner,operands,receivers,actual,formals,variable,0,budget);
    }

    private InvocationApplicability.Binding implicitBinding(Type caller,Type owner,List<? extends ExpressionTree> operands,Map<String,String> receivers,
            List<String> actual,List<String> formals,boolean variable,int depth,ResolutionBudget budget){
        for(int phase=0;phase<3;phase++){
            if(budget.exhausted)return null;
            InvocationApplicability.Binding plan=applicability.implicitBindingForPhase(formals,variable,actual.size(),phase);
            if(plan==null)continue;
            List<String> typed=contextualOperands(caller,owner.u,actual,operands,plan,receivers,depth,phase,budget);
            if(typed==null)continue;
            RuntimeTypeRelations.Relation relation=applicability.applicable(caller,owner,typed,plan,phase);
            if(budget.exhausted||relation==RuntimeTypeRelations.Relation.UNKNOWN)return null;
            if(relation==RuntimeTypeRelations.Relation.YES)return plan;
        }
        return null;
    }
    private static boolean polyArgument(ExpressionTree expression){
        ExpressionTree e=PathValueSemantics.unwrap(expression);
        return e instanceof MethodInvocationTree||e instanceof ConditionalExpressionTree||e instanceof SwitchExpressionTree
                ||e instanceof NewClassTree&&((NewClassTree)e).getIdentifier().toString().endsWith("<>");
    }
    /** Field selection is a declaration operation, independent of whether the
     * object's initializer can be executed. Hiding and competing parents must
     * be decided before type substitution or allocating a Heap slot. */
    private static final class FieldSearch {
        final ObjectLayoutIndex.Slot slot;final boolean unknown;
        FieldSearch(ObjectLayoutIndex.Slot slot,boolean unknown){this.slot=slot;this.unknown=unknown;}
    }
    ObjectLayoutIndex.Slot declaredField(Type caller,Unit scope,String concrete,String name){
        List<Object> key=Arrays.asList(caller,scope,concrete,name);
        Optional<ObjectLayoutIndex.Slot> field=fieldCache.get(key);
        if(field!=null)return field.orElse(null);
        ObjectLayoutIndex.Slot selected=searchDeclaredField(caller,scope,concrete,name);
        fieldCache.put(key,Optional.ofNullable(selected));
        return selected;
    }
    private ObjectLayoutIndex.Slot searchDeclaredField(Type caller,Unit scope,String concrete,String name){
        List<String> bounds=TypeEnvironment.intersection(concrete);if(bounds.isEmpty())bounds=Collections.singletonList(concrete);
        ObjectLayoutIndex.Slot selected=null;int[] steps={0};
        for(String bound:bounds){
            List<Type> choices=scopedTypes(scope,bound);if(choices.size()!=1)return null;Type root=choices.get(0);
            FieldSearch answer=fieldSearch(root,bound,name,Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>()),0,steps);
            if(answer.unknown)return null;if(answer.slot==null)continue;
            ObjectLayoutIndex.Slot slot=answer.slot;Set<Modifier> flags=slot.declaration.getModifiers().getFlags();
            if(slot.owner!=root&&flags.contains(Modifier.PRIVATE)||slot.owner.c.getKind()!=Tree.Kind.INTERFACE&&!ObjectLayoutIndex.accessible(slot.owner,caller,flags))return null;
            if(selected!=null&&(selected.declaration!=slot.declaration||!selected.type.equals(slot.type)))return null;
            selected=slot;
        }
        return selected;
    }
    /** 수신식의 선언 타입으로 필드를 선택한다. 수신식은 실행하거나 재평가하지 않는다. */
    ObjectLayoutIndex.Slot instanceField(Type caller,MemberSelectTree site,Map<String,String> receivers,
            java.util.function.Predicate<String> typeShadowed){
        ResolutionBudget budget=new ResolutionBudget();budget.typeShadowed=typeShadowed;
        ExpressionTree receiver=PathValueSemantics.unwrap(site.getExpression());
        String type=readUpper(captured(caller,receiver,argumentType(caller,receiver,receivers,0,null,budget),budget));
        if(type==null||budget.exhausted)return null;
        ObjectLayoutIndex.Slot field=declaredField(caller,caller.u,type,site.getIdentifier());
        return field!=null&&!field.declaration.getModifiers().getFlags().contains(Modifier.STATIC)
                &&field.owner.c.getKind()!=Tree.Kind.INTERFACE?field:null;
    }

    /** 암묵 record 접근자의 정적 선언은 해당 컴포넌트의 원본 노드다. */
    ObjectLayoutIndex.Slot recordAccessor(Type caller,MethodInvocationTree call,Map<String,String> receivers){
        if(!call.getArguments().isEmpty()||!call.getTypeArguments().isEmpty()||!(call.getMethodSelect() instanceof MemberSelectTree))return null;
        MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();
        ExpressionTree receiver=PathValueSemantics.unwrap(select.getExpression());
        if(!(receiver instanceof IdentifierTree))return null;
        String receiverName=((IdentifierTree)receiver).getName();
        String concrete="this".equals(receiverName)?receivers.getOrDefault(receiverName,caller.fq):receivers.get(receiverName);
        Type record=concrete==null?null:uniqueType(caller,concrete);
        if(record==null||record.c.getKind()!=Tree.Kind.RECORD
                ||!ObjectLayoutIndex.accessible(record,caller,record.c.getModifiers().getFlags()))return null;
        String name=select.getIdentifier();
        if(record.methods.stream().anyMatch(method->method.getName().equals(name)&&method.getParameters().isEmpty()))return null;
        ObjectLayoutIndex.Slot slot=declaredField(record,caller.u,concrete,name);
        return slot!=null&&slot.owner==record&&slot.declaration.isRecordComponent()?slot:null;
    }

    private FieldSearch fieldSearch(Type owner,String concrete,String name,Set<Type> active,int depth,int[] steps){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        if(depth>limits.maxCallDepth||++steps[0]>limits.maxPathsPerEntry||!active.add(owner))return new FieldSearch(null,true);
        try{
            Map<String,String> environment=TypeEnvironment.owner(owner,concrete);
            if(environment==null)return new FieldSearch(null,true);
            VariableTree found=null;
            for(VariableTree field:owner.fields)if(field.getName().equals(name)){if(found!=null)return new FieldSearch(null,true);found=field;}
            if(found!=null){String type=found.getType()==null?null:resolveType(owner,found.getType().toString(),environment);return type==null||type.startsWith("<")||type.startsWith("?")?new FieldSearch(null,true):new FieldSearch(new ObjectLayoutIndex.Slot(owner,found,type),false);}
            TypeHierarchy.Parents parents=hierarchy.parents(owner);
            if(parents.unresolved)return new FieldSearch(null,true);
            ObjectLayoutIndex.Slot selected=null;
            for(Type parent:parents.exact){
                String projected=TypeEnvironment.project(this,owner,concrete,parent);
                if(projected==null)return new FieldSearch(null,true);
                FieldSearch candidate=fieldSearch(parent,projected,name,active,depth+1,steps);
                if(candidate.unknown)return candidate;if(candidate.slot==null)continue;
                if(selected!=null&&(selected.declaration!=candidate.slot.declaration||!selected.type.equals(candidate.slot.type)))return new FieldSearch(null,true);
                selected=candidate.slot;
            }
            return new FieldSearch(selected,false);
        }finally{active.remove(owner);}
    }
    private String argumentType(Type caller,ExpressionTree expression,Map<String,String> receivers,int depth){return argumentType(caller,expression,receivers,depth,null,new ResolutionBudget());}
    String expressionType(Type caller,ExpressionTree expression,Map<String,String> receivers,java.util.function.Predicate<String> typeShadowed){
        ResolutionBudget budget=new ResolutionBudget();
        budget.typeShadowed=typeShadowed;
        return expressionType(caller,expression,receivers,budget);
    }
    String expressionType(Type caller,ExpressionTree expression,Map<String,String> receivers,Map<String,String> bindings,MethodLexicalIndex lexical){
        return expressionType(caller,expression,receivers,new ResolutionBudget(bindings,lexical));
    }
    /** Uses the same contextual expression type and assignment conversions as call selection. */
    boolean coverageConversion(Type owner,ExpressionTree value,String target,Map<String,String> locals,
            Map<String,String> bindings,MethodLexicalIndex lexical){
        if(target==null||"void".equals(target))return false;
        ResolutionBudget budget=new ResolutionBudget(bindings,lexical);
        String source=argumentType(owner,value,locals,0,target,budget);
        if(budget.exhausted||source==null)return false;
        if(target.equals(source))return true;
        if(InvocationApplicability.NULL_TYPE.equals(source))return !RuntimeTypeRelations.primitive(target)&&knownType(owner,target);
        if(runtimeTypes.assignment(owner.u,target,owner.u,source)==RuntimeTypeRelations.Relation.YES)return true;
        IntegralRange range=IntegralRange.bounds(target);
        Integer constant=budget.intConstant.apply(value);
        return range!=null&&"int".equals(source)&&constant!=null&&constant>=range.lower&&constant<=range.upper;
    }
    private String expressionType(Type caller,ExpressionTree expression,Map<String,String> receivers,ResolutionBudget budget){
        String type=argumentType(caller,expression,receivers,0,null,budget);
        return budget.exhausted?null:type;
    }

    /** 선택된 생성 선언과 할당 타입은 함께 전달한다. */
    static final class Creation {
        final String type;
        final ConstructorResolver.Selection selection;
        Creation(String type,ConstructorResolver.Selection selection){this.type=type;this.selection=selection;}
    }
    Creation construction(Type caller,MethodTree method,MethodShape shape,NewClassTree creation,
            Map<String,String> receivers,Map<String,String> variables,MethodLexicalIndex lexical){
        ResolutionBudget budget=new ResolutionBudget(variables,lexical);
        Creation selected=construction(caller,method,shape,creation,receivers,variables,0,budget);
        return budget.exhausted?null:selected;
    }
    private Creation construction(Type caller,MethodTree method,MethodShape shape,NewClassTree creation,
            Map<String,String> receivers,Map<String,String> variables,int depth,ResolutionBudget budget){
        if(depth>24||!budget.take())return null;
        if(creation.getIdentifier().toString().endsWith("<>")){
            String expected=expressionTarget(caller,method,shape,creation,receivers,variables,depth+1,budget);
            return diamond(caller,creation,receivers,expected,depth+1,budget);
        }
        String type=creationName(caller,creation,receivers,budget);
        ConstructorResolver.Selection selection=ConstructorResolver.creation(caller,creation,receivers,this,type,variables,budget.lexical);
        return selection.kind==ConstructorResolver.Kind.UNRESOLVED?null:new Creation(type,selection);
    }
    private String creationName(Type caller,NewClassTree creation,Map<String,String> receivers,ResolutionBudget budget){
        if(creation.getClassBody()!=null||creation.getEnclosingExpression()!=null||!budget.take())return null;
        String syntax=creation.getIdentifier().toString();
        if(budget.typeShadowed.test(syntax))return null;
        String name=syntax.endsWith("<>")?syntax.substring(0,syntax.length()-2):syntax;
        return resolveType(caller,name,expressionBindings(caller,receivers,budget));
    }
    /** 후보별 클래스·생성자 제약을 푼 뒤 위상 순서와 선언 특이성으로 하나의 호출을 고정한다. */
    private Creation diamond(Type caller,NewClassTree creation,Map<String,String> receivers,String expected,int depth,ResolutionBudget budget){
        if(depth>24||!creation.getTypeArguments().isEmpty())return null;
        String raw=creationName(caller,creation,receivers,budget);
        Type owner=raw==null?null:uniqueType(caller,raw);
        if(owner==null||owner.c.getTypeParameters().isEmpty()
                ||owner.c.getKind()!=Tree.Kind.CLASS&&owner.c.getKind()!=Tree.Kind.RECORD
                ||owner.c.getModifiers().getFlags().contains(Modifier.ABSTRACT)
                ||!ObjectLayoutIndex.accessible(owner,caller,owner.c.getModifiers().getFlags()))return null;
        List<Target> candidates=new ArrayList<>();
        boolean declaresConstructor=false;
        int arity=creation.getArguments().size();
        for(MethodTree method:owner.methods)if(method.getReturnType()==null){
            declaresConstructor=true;
            if(ObjectLayoutIndex.accessible(owner,caller,method.getModifiers().getFlags())
                    &&(phaseArity(method.getParameters(),arity,1)||phaseArity(method.getParameters(),arity,2)))
                candidates.add(new Target(owner,method));
        }
        if(declaresConstructor&&candidates.isEmpty())return null;
        List<String> actual=new ArrayList<>(arity);
        List<String> independent=new ArrayList<>(arity);
        for(ExpressionTree argument:creation.getArguments()){
            String type=argumentType(caller,argument,receivers,depth+1,null,budget);
            String converted=captured(caller,argument,type,budget);
            actual.add(converted);
            independent.add(polyArgument(argument)?null:converted);
        }
        if(actual.contains(null)||budget.exhausted)return null;
        if(!declaresConstructor)return implicitDiamond(caller,owner,raw,actual,expected,creation.getArguments(),receivers,depth,budget);
        for(int phase=0;phase<3;phase++){
            List<Target> specialized=new ArrayList<>();
            for(Target candidate:candidates)if(phaseArity(candidate,arity,phase)&&!impossibleFixedArray(caller,candidate,actual,phase,creation.getArguments())){
                if(!budget.take())return null;
                TypeEnvironment.DiamondBindings inferred=TypeEnvironment.diamond(this,runtimeTypes,caller,owner,candidate.method,
                        candidate.method.getParameters(),actual,phase==2,null);
                if(inferred!=null&&validOwner(owner,inferred.owner)){
                    Target typed=diamondTarget(caller,candidate.method,owner,inferred,actual,creation.getArguments(),receivers,depth,phase,budget);
                    if(typed!=null)specialized.add(typed);
                }else if(!applicability.violatesDeclaredBound(caller,candidate,independent,phase))
                    specialized.add(new Target(owner,candidate.method,Collections.emptyMap(),true));
            }
            InvocationApplicability.PhaseResult decision=applicability.resolvePhase(caller,specialized,actual,phase,false,true);
            if(!decision.terminal)continue;
            Target selected=decision.target;
            if(selected==null)return null;
            if(expected!=null){
                TypeEnvironment.DiamondBindings inferred=TypeEnvironment.diamond(this,runtimeTypes,caller,owner,selected.method,
                        selected.method.getParameters(),actual,phase==2,expected);
                if(inferred==null||!validOwner(owner,inferred.owner))return null;
                Target typed=diamondTarget(caller,selected.method,owner,inferred,actual,creation.getArguments(),receivers,depth,phase,budget);
                if(typed==null)return null;
                selected=applicability.resolvePhase(caller,Collections.singletonList(typed),actual,phase,false).target;
                if(selected==null)return null;
            }
            String type=raw+"<"+String.join(",",selected.ownerTypes.values())+">";
            return matchingCreation(caller,owner,type,expected,ConstructorResolver.explicit(selected));
        }
        return null;
    }

    private Target diamondTarget(Type caller,MethodTree method,Type owner,TypeEnvironment.DiamondBindings bindings,
            List<String> actual,List<? extends ExpressionTree> operands,Map<String,String> receivers,int depth,int phase,ResolutionBudget budget){
        Target target=new Target(owner,method,bindings.operands,bindings.owner,false);
        InvocationApplicability.Binding plan=applicability.bindingForPhase(target,actual.size(),phase);
        if(plan==null)return null;
        List<String> typed=contextualOperands(caller,owner.u,actual,operands,plan,receivers,depth,phase,budget);
        return typed==null?null:target.withInvocationTypes(typed).withPhase(phase);
    }
    private Creation matchingCreation(Type caller,Type owner,String type,String expected,ConstructorResolver.Selection selected){
        return expected==null||runtimeTypes.assignable(caller.u,expected,owner.u,type)==RuntimeTypeRelations.Relation.YES
                ?new Creation(type,selected):null;
    }
    private Creation implicitDiamond(Type caller,Type owner,String raw,List<String> actual,String expected,
            List<? extends ExpressionTree> operands,Map<String,String> receivers,int depth,ResolutionBudget budget){
        List<VariableTree> formals=new ArrayList<>();
        if(owner.c.getKind()==Tree.Kind.RECORD)
            for(VariableTree field:owner.fields)if(field.isRecordComponent())formals.add(field);
        boolean variable=!formals.isEmpty()&&formals.get(formals.size()-1).isVarArgs();
        int arity=actual.size();
        if(variable?arity<formals.size()-1:arity!=formals.size())return null;
        for(int phase=0;phase<=(variable?1:0);phase++){
            boolean expanded=phase!=0;
            if(!expanded&&arity!=formals.size())continue;
            TypeEnvironment.DiamondBindings bindings=TypeEnvironment.diamond(this,runtimeTypes,caller,owner,null,formals,actual,expanded,expected);
            if(bindings==null)continue;
            Map<String,String> inferred=bindings.owner;
            if(!validOwner(owner,inferred))continue;
            List<String> parameters=new ArrayList<>(formals.size());
            for(VariableTree formal:formals)parameters.add(resolveType(owner,variableType(formal),inferred));
            if(parameters.contains(null))continue;
            InvocationApplicability.Binding binding=implicitBinding(caller,owner,operands,receivers,actual,parameters,variable,depth,budget);
            if(binding!=null&&binding.expanded()==expanded){
                String type=raw+"<"+String.join(",",inferred.values())+">";
                return matchingCreation(caller,owner,type,expected,ConstructorResolver.implicit(owner,binding,inferred));
            }
        }
        return null;
    }

    /** 지역 var의 타입은 초기화식의 정적 선언으로 결정한다. 임시 capture의 상향 투영이 필요한 경우 유보한다. */
    /** 선언, var 추론, 활성 패턴 스코프 순으로 지역 슬롯의 선언 타입을 선택한다. */
    String localDeclarationType(Type owner,MethodTree method,VariableTree declaration,FlowPath<?> path,MethodLexicalIndex lexical){
        if(declaration.getType()!=null)return TypeEnvironment.substitute(declaration.getType().toString(),path.typeBindings);
        String inferred=lexical.inferredType(declaration);
        if(inferred!=null)return inferred.indexOf('#')<0?inferred:substitute(inferred,runtimeArguments(owner,method,path.receivers,path.typeBindings));
        ExpressionTree initializer=PathValueSemantics.unwrap(declaration.getInitializer());
        if(initializer instanceof IdentifierTree){
            String name=((IdentifierTree)initializer).getName();
            if(path.patternBindings.containsKey(name))return path.receivers.getOrDefault(name,"<unresolved-local-type>");
        }
        return "<unresolved-local-type>";
    }

    String inferredLocalType(Type owner,ExpressionTree initializer,Map<String,String> scope,Map<String,String> variables,
                             MethodLexicalIndex lexical){
        ResolutionBudget budget=new ResolutionBudget(variables,lexical);
        ExpressionTree expression=PathValueSemantics.unwrap(initializer);
        String type=expression instanceof SwitchExpressionTree?switchType(owner,(SwitchExpressionTree)expression,scope,0,budget):
                expressionType(owner,initializer,scope,budget);
        if(budget.exhausted)return null;
        if(type==null||type.isEmpty()||type.startsWith("<")||"void".equals(type))return null;
        for(int start=type.indexOf('#');start>=0;){
            int end=type.indexOf('#',start+1);
            if(end<0||!variables.containsValue(type.substring(start,end+1)))return null;
            start=type.indexOf('#',end+1);
        }
        return type;
    }

    private String argumentType(Type caller,ExpressionTree expression,Map<String,String> receivers,int depth,String expected,ResolutionBudget budget){
        if(depth>24||expression==null||!budget.take())return null;
        ExpressionTree e=PathValueSemantics.unwrap(expression);String known=staticArgumentType(caller,e,receivers);if(known!=null)return known;
        if(standardCharset(caller,e,receivers,budget.typeShadowed))return StandardReceiver.CHARSET;
        if(e instanceof LiteralTree&&((LiteralTree)e).getValue()==null)return InvocationApplicability.NULL_TYPE;
        if(e instanceof InstanceOfTree)return "boolean";
        if(e instanceof TypeCastTree)return resolveType(caller,((TypeCastTree)e).getType().toString(),expressionBindings(caller,receivers,budget));
        if(e instanceof NewClassTree){
            NewClassTree creation=(NewClassTree)e;
            if(platformCollection(caller,creation,expected)!=null)return expected;
            if(!creation.getIdentifier().toString().endsWith("<>"))return creationName(caller,creation,receivers,budget);
            Creation selected=diamond(caller,creation,receivers,expected,depth+1,budget);
            return selected==null?null:selected.type;
        }
        if(e instanceof NewArrayTree){NewArrayTree array=(NewArrayTree)e;if(array.getType()==null)return null;String type=resolveType(caller,array.getType().toString(),expressionBindings(caller,receivers,budget));if(type==null)return null;int rank=array.getDimensions().size();if(array.getInitializers()!=null)rank=1;for(int i=0;i<rank;i++)type+="[]";return type;}
        if(e instanceof MethodInvocationTree){
            MethodInvocationTree call=(MethodInvocationTree)e;
            ObjectLayoutIndex.Slot accessor=recordAccessor(caller,call,receivers);
            if(accessor!=null)return accessor.type;
            Target target=target(caller,call,receivers,null,depth+1,false,expected,budget);
            if(target!=null)return returnType(target);
            if(!(call.getMethodSelect() instanceof MemberSelectTree)||!call.getTypeArguments().isEmpty())return null;
            MemberSelectTree member=(MemberSelectTree)call.getMethodSelect();
            ExpressionTree receiver=PathValueSemantics.unwrap(member.getExpression());
            String name=member.getIdentifier();
            if(call.getArguments().isEmpty()&&name.equals("newInstance")){
                String standard=StandardReceiver.staticType(receiver,key->receivers.containsKey(key)||budget.typeShadowed.test(key),key->lexicalType(caller,key));
                if("javax.xml.parsers.DocumentBuilderFactory".equals(standard)&&scopedTypes(caller.u,standard).isEmpty())return standard;
            }
            if(call.getArguments().isEmpty()&&name.equals("newDocumentBuilder")){
                String factory=argumentType(caller,receiver,receivers,depth+1,null,budget);
                if("javax.xml.parsers.DocumentBuilderFactory".equals(factory)&&scopedTypes(caller.u,factory).isEmpty())return "javax.xml.parsers.DocumentBuilder";
            }
            if(CollectionExecution.possibleMethod(name)){
                String collectionType=argumentType(caller,receiver,receivers,depth+1,null,budget);
                CollectionExecution.Operation collection=collectionOperation(caller,call,collectionType,receivers,budget,depth);
                if(collection!=null)return CollectionExecution.returnType(collection,collectionType);
            }
            if(name.equals("createStatement")||name.equals("prepareStatement")||name.equals("prepareCall")){
                String owner=argumentType(caller,receiver,receivers,depth+1,null,budget);
                if(JdbcApi.CONNECTION.equals(owner)&&scopedTypes(caller.u,owner).isEmpty()){
                    List<String> types=new ArrayList<>();
                    for(ExpressionTree argument:call.getArguments())types.add(argumentType(caller,argument,receivers,depth+1,null,budget));
                    String jdbc=JdbcApi.factoryResult(owner,name,types);
                    if(jdbc!=null)return jdbc;
                }
            }
            if(name.equals("getBytes")){
                String type=argumentType(caller,receiver,receivers,depth+1,null,budget);
                String argument=call.getArguments().size()==1?argumentType(caller,call.getArguments().get(0),receivers,depth+1,null,budget):null;
                return StandardReceiver.stringBytes(call,resolveType(caller,type,Collections.emptyMap()),
                        resolveType(caller,argument,Collections.emptyMap()))!=null?"byte[]":null;
            }
            if(StandardReceiver.base64Encoding(call,name)
                    &&StandardReceiver.factory(receiver,key->receivers.containsKey(key)||budget.typeShadowed.test(key),key->lexicalType(caller,key))==StandardReceiver.Factory.BASE64_ENCODER){
                String arg=argumentType(caller,call.getArguments().get(0),receivers,depth+1,null,budget);
                if("byte[]".equals(arg)||InvocationApplicability.NULL_TYPE.equals(arg))return "java.lang.String";
            }
            return null;
        }
        if(e instanceof MemberSelectTree){
            MemberSelectTree member=(MemberSelectTree)e;
            Type constantOwner=constantOwner(caller,member.getExpression(),receivers,member.getIdentifier());
            if(constantOwner!=null){
                ValueFacts constant=fieldConstants.of(constantOwner).get(member.getIdentifier());
                return constant.primitiveType==null?"java.lang.String":constant.primitiveType;
            }
            String receiver=argumentType(caller,member.getExpression(),receivers,depth+1,null,budget);
            receiver=readUpper(captured(caller,member.getExpression(),receiver,budget));if(receiver==null)return null;if(receiver.endsWith("[]")&&"length".equals(member.getIdentifier()))return "int";
            ObjectLayoutIndex.Slot field=declaredField(caller,caller.u,receiver,member.getIdentifier());return field==null?null:field.type;
        }
        if(e instanceof IdentifierTree&&"this".equals(e.toString()))return receivers.getOrDefault("this",caller.fq);
        if(e instanceof IdentifierTree&&"super".equals(e.toString())){Tree parent=caller.c.getExtendsClause();return parent==null?null:resolveType(caller,parent.toString(),ownerBindings(caller,receivers));}
        if(e instanceof ArrayAccessTree){String array=argumentType(caller,((ArrayAccessTree)e).getExpression(),receivers,depth+1,null,budget);return array!=null&&array.endsWith("[]")?array.substring(0,array.length()-2):null;}
        if(e instanceof AssignmentTree)return argumentType(caller,((AssignmentTree)e).getVariable(),receivers,depth+1,null,budget);
        if(e instanceof CompoundAssignmentTree)return argumentType(caller,((CompoundAssignmentTree)e).getVariable(),receivers,depth+1,null,budget);
        if(e instanceof UnaryTree){
            String operand=argumentType(caller,((UnaryTree)e).getExpression(),receivers,depth+1,null,budget);
            if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)return "boolean";
            if(IntegralSemantics.step(e.getKind())!=null)return operand;
            return NumericSemantics.unaryType(e.getKind(),scalarDeclaration(caller,operand));
        }
        if(e instanceof BinaryTree){BinaryTree b=(BinaryTree)e;Tree.Kind kind=e.getKind();
            if(ValueFacts.comparison(kind)||kind==Tree.Kind.CONDITIONAL_AND||kind==Tree.Kind.CONDITIONAL_OR)return "boolean";
            String left=argumentType(caller,b.getLeftOperand(),receivers,depth+1,null,budget),right=argumentType(caller,b.getRightOperand(),receivers,depth+1,null,budget);
            if(kind==Tree.Kind.PLUS&&(isString(left)||isString(right)))return "java.lang.String";
            left=scalarDeclaration(caller,left);
            right=scalarDeclaration(caller,right);
            if(BooleanSemantics.eager(kind)&&"boolean".equals(ScalarConversion.numericPrimitive(left))
                    &&"boolean".equals(ScalarConversion.numericPrimitive(right)))return "boolean";
            return IntegralSemantics.binary(kind)?NumericSemantics.promote(kind,left,right):null;
        }
        if(e instanceof SwitchExpressionTree){
            SwitchExpressionTree choice=(SwitchExpressionTree)e;
            if(expected==null)return switchType(caller,choice,receivers,depth+1,budget);
            return switchConversion(caller,choice,caller.u,expected,receivers,depth+1,1,budget)==RuntimeTypeRelations.Relation.YES?expected:null;
        }
        if(e instanceof ConditionalExpressionTree){
            ConditionalExpressionTree c=(ConditionalExpressionTree)e;
            String a=argumentType(caller,c.getTrueExpression(),conditionalScope(c,true,receivers,budget),depth+1,expected,budget);
            String b=argumentType(caller,c.getFalseExpression(),conditionalScope(c,false,receivers,budget),depth+1,expected,budget);
            if(Objects.equals(a,b))return a;
            if(a!=null&&b!=null){
                String left=resolveType(caller,a,Collections.emptyMap()),right=resolveType(caller,b,Collections.emptyMap());
                if(left!=null&&left.equals(right))return left;
                String scalar=NumericSemantics.conditionalType(c,runtimeTypes.scalarDeclaration(caller.u,left),
                        runtimeTypes.scalarDeclaration(caller.u,right),budget.intConstant,budget.nonConstantIntegral);
                if(scalar!=null)return scalar;
                if(InvocationApplicability.NULL_TYPE.equals(a)&&right!=null&&!RuntimeTypeRelations.primitive(right))return right;
                if(InvocationApplicability.NULL_TYPE.equals(b)&&left!=null&&!RuntimeTypeRelations.primitive(left))return left;
            }
            // 숫자·boolean 조건식은 개별 팔보다 먼저 조건식 자체의 타입이 정해진다.
            // 참조 조건식에서만 호출 문맥을 각 팔에 적용한다.
            if(expected!=null&&!RuntimeTypeRelations.primitive(expected)&&referenceConditional(caller.u,a,b)
                    &&(InvocationApplicability.NULL_TYPE.equals(a)||runtimeTypes.assignment(caller.u,expected,caller.u,a)==RuntimeTypeRelations.Relation.YES)
                    &&(InvocationApplicability.NULL_TYPE.equals(b)||runtimeTypes.assignment(caller.u,expected,caller.u,b)==RuntimeTypeRelations.Relation.YES))return expected;
            if(expected==null&&referenceConditional(caller.u,a,b)
                    &&!RuntimeTypeRelations.primitive(a)&&!RuntimeTypeRelations.primitive(b)){
                // 분기 중 하나가 양쪽의 유일한 상위 타입이면 독립 조건식의 선언 타입으로 사용한다.
                RuntimeTypeRelations.Relation aFromB=runtimeTypes.assignment(caller.u,a,caller.u,b);
                RuntimeTypeRelations.Relation bFromA=runtimeTypes.assignment(caller.u,b,caller.u,a);
                if(aFromB==RuntimeTypeRelations.Relation.YES&&bFromA==RuntimeTypeRelations.Relation.NO)return a;
                if(bFromA==RuntimeTypeRelations.Relation.YES&&aFromB==RuntimeTypeRelations.Relation.NO)return b;
            }
            return null;}
        return null;
    }
    private static Map<String,String> conditionalScope(ConditionalExpressionTree choice,boolean truth,Map<String,String> receivers,ResolutionBudget budget){
        if(budget.lexical==null)return receivers;
        ExpressionTree arm=truth?choice.getTrueExpression():choice.getFalseExpression();
        Map<String,String> scoped=budget.lexical.atOr(arm,receivers);
        if(scoped==receivers)return receivers;
        Set<String> bindings=PatternScope.patternScope(choice.getCondition(),truth,0).keySet();
        if(bindings.isEmpty())return receivers;
        Map<String,String> result=new HashMap<>(receivers);
        for(String name:bindings)if(scoped.containsKey(name))result.put(name,scoped.get(name));
        return result;
    }
    /** 대입·반환·호출의 목표 타입 또는 독립 switch의 결과 타입을 실행기도 공유한다. */
    String switchResultType(Type caller,MethodTree method,MethodShape shape,SwitchExpressionTree site,Map<String,String> receivers,
            Map<String,String> variables,MethodLexicalIndex lexical){
        ResolutionBudget budget=new ResolutionBudget(variables,lexical);
        String target=expressionTarget(caller,method,shape,site,receivers,variables,0,budget);
        if(target!=null)return target;
        String type=switchType(caller,site,receivers,0,budget);
        return budget.exhausted?null:type;
    }

    /** 화살표와 yield가 전달하는 결과만 수집한다. 내부 switch의 yield는 별도로 처리한다. */
    private List<ExpressionTree> switchResults(SwitchExpressionTree site,int depth,ResolutionBudget budget){
        if(depth>24||site.getCases().stream().noneMatch(CaseTree::isDefault))return null;
        List<ExpressionTree> results=new ArrayList<>();
        Deque<Tree> pending=new ArrayDeque<>();
        for(CaseTree arm:site.getCases()){
            if(!budget.take())return null;
            if(arm.getBody() instanceof ExpressionTree)results.add((ExpressionTree)arm.getBody());
            else if(arm.getBody()!=null)pending.addLast(arm.getBody());
            else if(arm.getStatements()!=null)pending.addAll(arm.getStatements());
        }
        while(!pending.isEmpty()){
            if(!budget.take())return null;
            Tree node=pending.removeLast();
            if(node instanceof YieldTree)results.add(((YieldTree)node).getValue());
            else if(node instanceof StatementTree&&!(node instanceof ClassTree))pending.addAll(node.children());
            else if(node instanceof CatchTree||node instanceof CaseTree)pending.addAll(node.children());
        }
        return results;
    }

    /** 호출의 strict/loose 변환을 switch 결과식 각각에 적용한다. */
    private RuntimeTypeRelations.Relation switchConversion(Type caller,SwitchExpressionTree site,Unit formalScope,
            String formal,Map<String,String> receivers,int depth,int phase,ResolutionBudget budget){
        List<ExpressionTree> results=switchResults(site,depth,budget);
        if(results==null||results.isEmpty())return RuntimeTypeRelations.Relation.UNKNOWN;
        boolean unknown=false;
        for(ExpressionTree result:results){
            Map<String,String> scope=budget.lexical==null?receivers:budget.lexical.atOr(result,receivers);
            ExpressionTree expression=PathValueSemantics.unwrap(result);
            RuntimeTypeRelations.Relation relation;
            if(expression instanceof SwitchExpressionTree)
                relation=switchConversion(caller,(SwitchExpressionTree)expression,formalScope,formal,scope,depth+1,phase,budget);
            else {
                String actual=argumentType(caller,result,scope,depth+1,formal,budget);
                relation=applicability.conversion(caller.u,actual,formalScope,formal,phase!=0);
            }
            if(relation==RuntimeTypeRelations.Relation.NO)return relation;
            unknown|=relation==RuntimeTypeRelations.Relation.UNKNOWN;
        }
        return unknown?RuntimeTypeRelations.Relation.UNKNOWN:RuntimeTypeRelations.Relation.YES;
    }

    /** 선택 경로 하나의 실행값으로 switch 선언 타입을 결정하지 않는다. */
    private String switchType(Type caller,SwitchExpressionTree site,Map<String,String> receivers,int depth,ResolutionBudget budget){
        List<ExpressionTree> results=switchResults(site,depth,budget);
        if(results==null||results.isEmpty())return null;
        List<String> declared=new ArrayList<>(results.size());
        Set<String> types=new LinkedHashSet<>();
        for(ExpressionTree result:results){
            Map<String,String> scope=budget.lexical==null?receivers:budget.lexical.atOr(result,receivers);
            String type=argumentType(caller,result,scope,depth+1,null,budget);
            if(type==null||"void".equals(type))return null;
            declared.add(scalarDeclaration(caller,type));
            types.add(type);
        }
        if(types.size()==1)return types.iterator().next();
        if(declared.stream().allMatch(type->"boolean".equals(ScalarConversion.numericPrimitive(type))))return "boolean";
        if(declared.stream().allMatch(type->NumericSemantics.numeric(ScalarConversion.numericPrimitive(type))))
            return NumericSemantics.choiceType(declared,results,budget.intConstant,budget.nonConstantIntegral);
        if(types.stream().anyMatch(RuntimeTypeRelations::primitive))return null;
        types.remove(InvocationApplicability.NULL_TYPE);
        // 서로 다른 인스턴스화의 wildcard LUB는 단순 상위 타입으로 추측하지 않는다.
        Set<String> raws=new HashSet<>();
        for(String type:types)if(!raws.add(TypeEnvironment.raw(type)))return null;
        String selected=null;
        for(String candidate:types){
            boolean accepts=true;
            for(String source:types){
                if(!budget.take())return null;
                accepts&=runtimeTypes.assignment(caller.u,candidate,caller.u,source)==RuntimeTypeRelations.Relation.YES;
                if(!accepts)break;
            }
            if(accepts){if(selected!=null)return null;selected=candidate;}
        }
        return selected;
    }
    private static boolean isString(String type){return "String".equals(type)||"java.lang.String".equals(type);}
    CollectionExecution.Operation platformCollection(Type owner,NewClassTree creation,String target){
        if(target==null||creation.getClassBody()!=null||creation.getEnclosingExpression()!=null||!creation.getTypeArguments().isEmpty())return null;
        String syntax=creation.getIdentifier().toString();
        String concrete=lexicalType(owner,TypeEnvironment.raw(syntax));
        if(!scopedTypes(owner.u,concrete).isEmpty())return null;
        if(!syntax.endsWith("<>")){
            String declared=resolveType(owner,syntax,Collections.emptyMap());
            if(declared==null||!Objects.equals(DeclaredTypeResolver.typeArguments(declared),DeclaredTypeResolver.typeArguments(target)))return null;
        }
        return CollectionExecution.construction(concrete,target,creation.getArguments().size());
    }
    CollectionExecution.Operation collectionOperation(Type owner,MethodInvocationTree call,Map<String,String> scope,
             Map<String,String> bindings,MethodLexicalIndex lexical){
        if(!(call.getMethodSelect() instanceof MemberSelectTree)||
                !CollectionExecution.possibleMethod(((MemberSelectTree)call.getMethodSelect()).getIdentifier()))return null;
        ResolutionBudget budget=new ResolutionBudget(bindings,lexical);
        String receiver=argumentType(owner,((MemberSelectTree)call.getMethodSelect()).getExpression(),scope,0,null,budget);
        return collectionOperation(owner,call,receiver,scope,budget,0);
    }
    private CollectionExecution.Operation collectionOperation(Type owner,MethodInvocationTree call,String receiver,
            Map<String,String> scope,ResolutionBudget budget,int depth){
        if(!call.getTypeArguments().isEmpty()||CollectionExecution.elementType(receiver)==null)return null;
        String raw=TypeEnvironment.raw(receiver);
        if(!scopedTypes(owner.u,raw).isEmpty())return null;
        String name=((MemberSelectTree)call.getMethodSelect()).getIdentifier();
        List<? extends ExpressionTree> args=call.getArguments();
        CollectionExecution.Operation operation=CollectionExecution.operation(receiver,name,args.size());
        if(operation==null||args.isEmpty())return operation;
        String first=argumentType(owner,args.get(0),scope,depth+1,null,budget);
        switch(operation){
            case LIST_GET:case LIST_SET:
                if(!ScalarConversion.widening(ScalarConversion.numericPrimitive(first),"int"))return null;
                break;
            case MAP_GET:case MAP_PUT:case MAP_CONTAINS:
                if(!isString(first))return null;
                break;
            default:break;
        }
        int write=operation==CollectionExecution.Operation.LIST_ADD?0:
                operation==CollectionExecution.Operation.LIST_SET||operation==CollectionExecution.Operation.MAP_PUT?1:-1;
        if(write>=0){
            String source=write==0?first:argumentType(owner,args.get(write),scope,depth+1,null,budget);
            if(!InvocationApplicability.NULL_TYPE.equals(source)&&runtimeTypes.assignment(owner.u,CollectionExecution.elementType(receiver),owner.u,source)!=RuntimeTypeRelations.Relation.YES)return null;
        }
        return operation;
    }
    /** 선언 계층을 조회한다. 가려진 부모 시그니처는 제외하고 서로 다른 부모의 모호한 선언은 보존한다. */
    List<Target> methodChoices(Type owner,Type caller,String name,int arity,boolean staticOnly,Set<Type> active,int depth,int[] visited,Type receiver){
        if(depth>limits.maxCallDepth||++visited[0]>limits.maxPathsPerEntry||!active.add(owner))return null;
        try{
            List<Target> local=new ArrayList<>(),inherited=new ArrayList<>();
            for(MethodTree m:owner.namedMethods(name)){
                if(m.getReturnType()==null||staticOnly&&!m.getModifiers().getFlags().contains(Modifier.STATIC)||!accessibleMethod(owner,caller,m,depth,receiver))continue;
                boolean varargs=m.getParameters().stream().anyMatch(VariableTree::isVarArgs);
                if(varargs?arity>=m.getParameters().size()-1:m.getParameters().size()==arity)local.add(new Target(owner,m));
            }
            TypeHierarchy.Parents parents=hierarchy.parents(owner);boolean unknown=parents.unresolved;
            for(Type parent:parents.exact){
                if(staticOnly&&parent.c.getKind()==Tree.Kind.INTERFACE)continue;
                List<Target> found=methodChoices(parent,caller,name,arity,staticOnly,active,depth+1,visited,receiver);if(found==null)return null;
                for(Target candidate:found){
                    List<String> signature=exactSignature(candidate.type,candidate.method);
                    boolean shadowed=false;for(Target own:local){List<String> ownSignature=exactSignature(own.type,own.method);if(signature!=null&&signature.equals(ownSignature)&&signature.stream().allMatch(x->sameDispatchType(own.type.u,candidate.type.u,x))){shadowed=true;break;}}
                    if(!shadowed&&inherited.stream().noneMatch(x->x.type==candidate.type&&x.method==candidate.method))inherited.add(candidate);
                }
            }
            // 알려지지 않은 부모의 메서드를 추측하지 않는다. 기존 단일 직접 선언 후보만 유지한다.
            if(unknown){return local.size()==1?local:null;}
            local.addAll(inherited);return local;
        }finally{active.remove(owner);}
    }
    static final class RuntimeCandidate {
        final Type runtime;final Target target;
        RuntimeCandidate(Type runtime,Target target){this.runtime=runtime;this.target=target;}
    }
    static final class Dispatch {
        final List<RuntimeCandidate> runtimeCandidates;
        final List<Target> alternatives;
        final boolean ambiguous,exhaustive;
        final Target exactTarget;
        Dispatch(List<Target> alternatives,boolean ambiguous){this(alternatives,ambiguous,false);}
        Dispatch(List<Target> alternatives,boolean ambiguous,boolean exhaustive){this(alternatives,ambiguous,exhaustive,null);}
        Dispatch(List<Target> alternatives,boolean ambiguous,boolean exhaustive,Target exactTarget){this(alternatives,ambiguous,exhaustive,exactTarget,Collections.emptyList());}
        Dispatch(List<Target> alternatives,boolean ambiguous,boolean exhaustive,Target exactTarget,List<RuntimeCandidate> runtimeCandidates){this.alternatives=Collections.unmodifiableList(new ArrayList<>(alternatives));this.ambiguous=ambiguous;this.exhaustive=exhaustive;this.exactTarget=exactTarget;this.runtimeCandidates=Collections.unmodifiableList(new ArrayList<>(runtimeCandidates));}
    }
    /** A concrete body candidate is not a unique runtime dispatch proof. For a
     * known source subclass with an overriding signature (or an uncertain
     * generic/vararg signature), prevent base-only effect publication. */
    Dispatch dispatch(Type caller,MethodInvocationTree call,Map<String,String> receivers,Target target,Type allocated){
        return dispatch(caller,call,receivers,target,allocated,allocated==null?null:allocated.fq);
    }
    Dispatch dispatch(Type caller,MethodInvocationTree call,Map<String,String> receivers,Target target,Type allocated,String concrete){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        Set<Modifier> flags=target.method.getModifiers().getFlags();
        if(flags.contains(Modifier.STATIC)||flags.contains(Modifier.PRIVATE)||flags.contains(Modifier.FINAL))return new Dispatch(Collections.emptyList(),false,true);
        ExpressionTree selector=call.getMethodSelect();Type receiver=caller;
        if(selector instanceof MemberSelectTree){
            ExpressionTree expression=((MemberSelectTree)selector).getExpression();
            while(expression instanceof ParenthesizedTree)expression=((ParenthesizedTree)expression).getExpression();
            if(expression instanceof IdentifierTree&&((IdentifierTree)expression).getName().equals("super"))return new Dispatch(Collections.emptyList(),false,true);
            if(!(expression instanceof IdentifierTree&&((IdentifierTree)expression).getName().equals("this"))){
                String name=argumentType(caller,expression,receivers,0);List<Type> choices=name==null?Collections.emptyList():scopedTypes(caller.u,name);
                receiver=choices.size()==1?choices.get(0):target.type;
            }
        }
        // The exact allocation is known only for the supported local heap domain.
        // If it differs from the declared body, dynamic selection must not be guessed.
        if(allocated!=null){
            if(allocated==target.type)return new Dispatch(Collections.emptyList(),false,true);
            // Resolve against the concrete allocation, not the erased receiver.
            Target exact=concreteImplementation(target,allocated,concrete);
            return exact!=null?new Dispatch(Collections.emptyList(),false,true,exact):new Dispatch(Collections.emptyList(),true);
        }
        if(receiver.c.getModifiers().getFlags().contains(Modifier.FINAL)||receiver.c.getKind()==Tree.Kind.RECORD)return new Dispatch(Collections.emptyList(),false,true);
        boolean contextual=caller.u.file.scope==io.javaapplicationanalyzer.model.SourceFile.Scope.TEST
                ||!target.types.isEmpty()||!target.type.c.getTypeParameters().isEmpty()||!target.method.getTypeParameters().isEmpty();
        DispatchKey key=new DispatchKey(receiver,target.method);Dispatch cached=contextual?null:dispatchCache.get(key);if(cached!=null)return cached;
        List<Type> closed=hierarchy.closedConcreteTypes(caller.u,receiver);
        if(closed!=null&&!closed.isEmpty()){
            List<Target> implementations=closedImplementations(target,closed);
            if(implementations!=null){
                List<RuntimeCandidate> runtimeCandidates=new ArrayList<>();List<Target> unique=new ArrayList<>();Set<MethodTree> seen=Collections.newSetFromMap(new IdentityHashMap<MethodTree,Boolean>());
                for(int i=0;i<closed.size();i++){Target implementation=implementations.get(i);runtimeCandidates.add(new RuntimeCandidate(closed.get(i),implementation));if(seen.add(implementation.method))unique.add(implementation);}
                Dispatch result=new Dispatch(unique,true,true,null,runtimeCandidates);if(!contextual)dispatchCache.put(key,result);return result;
            }
        }
        TypeHierarchy.Descendants descendants=hierarchy.descendants(caller.u,receiver);
        // Specialization affects cache identity. Ambiguity requires an unresolved hierarchy or a competing declaration.
        List<String> signature=exactSignature(target.type,target.method);List<Target> alternatives=new ArrayList<>();boolean ambiguous=!descendants.bounded||receiver.c.getModifiers().getFlags().contains(Modifier.SEALED);
        int[] inspected={0};
        Set<MethodTree> included=Collections.newSetFromMap(new IdentityHashMap<MethodTree,Boolean>());
        // A class can satisfy an interface with a public method inherited from
        // an otherwise unrelated superclass. Memoize that superclass lookup
        // for this signature; direct and inherited bodies are deduplicated.
        boolean inheritedContract=target.type.c.getKind()==Tree.Kind.INTERFACE&&signature!=null;
        Map<Type,InheritedBody> inherited=inheritedContract?new IdentityHashMap<>():Collections.emptyMap();
        search: for(Type child:descendants.types){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            boolean possibleOwn=false;
            for(MethodTree method:child.namedMethods(target.method.getName())){
                if(++inspected[0]>limits.maxPathsPerEntry){ambiguous=true;break search;}
                Set<Modifier> candidateFlags=method.getModifiers().getFlags();
                if(method.getReturnType()==null||candidateFlags.contains(Modifier.STATIC)||candidateFlags.contains(Modifier.PRIVATE))continue;
                if(method.getParameters().size()!=target.method.getParameters().size()){
                    if(method.getParameters().stream().anyMatch(VariableTree::isVarArgs)&&target.method.getParameters().size()>=method.getParameters().size()-1){ambiguous=true;possibleOwn=true;}
                    continue;
                }
                List<String> next=exactSignature(child,method);
                if(signature!=null&&next!=null&&!signature.equals(next)&&child.c.getTypeParameters().isEmpty()&&target.type.c.getTypeParameters().isEmpty())continue;
                ambiguous=true;possibleOwn=true;
                if(signature!=null&&signature.equals(next)&&signature.stream().allMatch(name->sameDispatchType(target.type.u,child.u,name))&&method.getBody()!=null&&included.add(method))alternatives.add(new Target(child,method));
            }
            if(inheritedContract&&!possibleOwn&&child.c.getKind()==Tree.Kind.CLASS&&!child.c.getModifiers().getFlags().contains(Modifier.ABSTRACT)){
                Type parent=exactSuperclass(child);
                InheritedBody implementation=parent==null?(child.c.getExtendsClause()==null?InheritedBody.ABSENT:InheritedBody.UNKNOWN):inheritedInterfaceBody(parent,target,signature,inherited,inspected,0);
                if(inspected[0]>limits.maxPathsPerEntry){ambiguous=true;break;}
                if(implementation.unresolved)ambiguous=true;
                if(implementation.target!=null){ambiguous=true;if(included.add(implementation.target.method))alternatives.add(implementation.target);}
            }
        }
        Dispatch result=new Dispatch(alternatives,ambiguous);if(!contextual)dispatchCache.put(key,result);return result;
    }
    /** Select one concrete implementation for each proven runtime type. Only
     * exact public non-generic signatures are eligible; inherited ambiguity
     * (including class/default conflicts) prevents an exhaustive effect proof. */
    private List<Target> closedImplementations(Target contract,List<Type> concrete){
        List<Target> result=new ArrayList<>();
        for(Type runtime:concrete){Target selected=concreteImplementation(contract,runtime,runtime.fq);if(selected==null)return null;result.add(selected);}
        return result;
    }
    private List<String> resolvedSignature(Target target){
        if(target.unresolved)return null;
        List<String> signature=new ArrayList<>();for(VariableTree formal:target.method.getParameters()){
            String type=resolveType(target.type,variableType(formal),target.types);if(type==null||type.startsWith("<"))return null;signature.add(type);
        }
        return signature;
    }
    private boolean sameSignature(Target a,Target b){
        List<String> x=resolvedSignature(a),y=resolvedSignature(b);if(x==null||y==null||x.size()!=y.size())return false;
        for(int i=0;i<x.size();i++)if(runtimeTypes.sameArgument(a.type.u,x.get(i),b.type.u,y.get(i),0)!=RuntimeTypeRelations.Relation.YES)return false;
        return true;
    }
    /** Do not remove an overload merely because inference happened to make its
     * arguments equal. Only a matching declaration signature across owners can shadow. */
    private boolean overrides(Target child,Target parent){
        if(child.type==parent.type||child.unresolved||parent.unresolved||child.method.getModifiers().getFlags().contains(Modifier.STATIC)||parent.method.getModifiers().getFlags().contains(Modifier.STATIC))return false;
        Set<Modifier> childFlags=child.method.getModifiers().getFlags(),parentFlags=parent.method.getModifiers().getFlags();
        if(childFlags.contains(Modifier.PRIVATE)||parentFlags.contains(Modifier.PRIVATE)||parentFlags.contains(Modifier.FINAL))return false;
        if(!parentFlags.contains(Modifier.PUBLIC)&&!parentFlags.contains(Modifier.PROTECTED)&&parent.type.c.getKind()!=Tree.Kind.INTERFACE&&(!parent.type.u.pkg.equals(child.type.u.pkg)||!parent.type.u.module.equals(child.type.u.module)))return false;
        return runtimeTypes.assignable(parent.type.u,parent.type.fq,child.type.u,child.type.fq)==RuntimeTypeRelations.Relation.YES&&TypeEnvironment.subsignature(this,child,parent);
    }
    private List<Target> mostDerived(List<Target> choices){
        List<Target> result=new ArrayList<>();for(Target target:choices){boolean shadowed=false;for(Target other:choices)if(other!=target&&overrides(other,target)){shadowed=true;break;}if(!shadowed)result.add(target);}
        return result;
    }
    private Target concreteImplementation(Target contract,Type runtime,String concrete){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        if(concrete==null||!validOwner(runtime,TypeEnvironment.owner(runtime,concrete))||contract.unresolved)return null;
        Set<Modifier> contractFlags=contract.method.getModifiers().getFlags();
        if(contract.type.c.getKind()!=Tree.Kind.INTERFACE&&!contractFlags.contains(Modifier.PUBLIC)
                &&!contractFlags.contains(Modifier.PROTECTED)&&!ObjectLayoutIndex.accessible(contract.type,runtime,contractFlags))return null;
        String contractUse=TypeEnvironment.project(this,runtime,concrete,contract.type);
        if(contractUse==null||!validOwner(contract.type,TypeEnvironment.owner(contract.type,contractUse)))return null;
        Map<String,String> projected=TypeEnvironment.owner(contract.type,contractUse);
        if(!projected.equals(contract.ownerTypes))return null;
        List<String> signature=resolvedSignature(contract);if(signature==null)return null;
        List<Target> choices=methodChoices(runtime,runtime,contract.method.getName(),signature.size(),false,new HashSet<Type>(),0,new int[]{0},runtime);
        if(choices==null)return null;
        List<Target> matching=new ArrayList<>();
        for(Target candidate:choices){
            if(candidate.method.getParameters().size()!=signature.size())continue;
            String use=TypeEnvironment.project(this,runtime,concrete,candidate.type);
            Map<String,String> environment=TypeEnvironment.owner(candidate.type,use);
            if(use==null||!validOwner(candidate.type,environment))return null;
            Target declaration=new Target(candidate.type,candidate.method,environment);
            // Ignore unrelated overloads, including those with a different
            // number of type variables. Only a declaration-level subsignature
            // can implement the already selected invocation contract.
            boolean equivalent=TypeEnvironment.equivalentSignature(this,declaration,contract);
            if(!equivalent&&!TypeEnvironment.subsignature(this,declaration,contract))continue;
            List<String> explicit=new ArrayList<>();
            if(equivalent)for(TypeParameterTree p:contract.method.getTypeParameters()){String value=contract.types.get(p.getName());if(value==null)return null;explicit.add(value);}
            Map<String,String> bound=TypeEnvironment.method(this,runtimeTypes,runtime,declaration,Collections.emptyList(),explicit);
            if(bound==null)return null;
            Target contextual=new Target(candidate.type,candidate.method,bound,environment,false);
            if(resolvedSignature(contextual)==null)return null;
            if(equivalent&&!sameSignature(contract,contextual))return null;
            // An erased implementation with a broader return type still needs
            // the caller's checkcast. Do not publish it as an exact typed exit.
            String expectedReturn=returnType(contract),actualReturn=returnType(contextual);
            if(expectedReturn==null||actualReturn==null)return null;
            if(!expectedReturn.equals("void")&&runtimeTypes.assignment(contract.type.u,expectedReturn,contextual.type.u,actualReturn)!=RuntimeTypeRelations.Relation.YES)return null;
            if(expectedReturn.equals("void")&&!actualReturn.equals("void"))return null;
            matching.add(contextual);
        }
        matching=mostDerived(matching);
        // Class bodies take precedence over interface default implementations.
        List<Target> classes=new ArrayList<>();for(Target candidate:matching)if(candidate.type.c.getKind()!=Tree.Kind.INTERFACE)classes.add(candidate);
        if(!classes.isEmpty())matching=classes;
        if(matching.size()!=1)return null;
        Target selected=matching.get(0);Set<Modifier> flags=selected.method.getModifiers().getFlags();
        return selected.method.getBody()!=null&&!flags.contains(Modifier.STATIC)&&!flags.contains(Modifier.PRIVATE)
                &&(ObjectLayoutIndex.accessible(selected.type,runtime,flags)||flags.contains(Modifier.PROTECTED)||selected.type.c.getKind()==Tree.Kind.INTERFACE)?selected:null;
    }

    /** Exact, non-generic superclass edge only. Never search unrelated interface
     * default methods here; that needs a separate most-specific-default proof. */
    private Type exactSuperclass(Type child){
        if(child.c.getExtendsClause()==null||!child.c.getTypeParameters().isEmpty())return null;
        Tree edge=child.c.getExtendsClause();
        if(!(edge instanceof IdentifierTree||edge instanceof MemberSelectTree))return null;
        List<Type> candidates=scopedTypes(child.u,child.u.resolve(edge.toString()));
        if(candidates.size()!=1)return null;
        Type parent=candidates.get(0);
        return parent.c.getKind()==Tree.Kind.CLASS&&parent.c.getTypeParameters().isEmpty()?parent:null;
    }
    private static final class InheritedBody {
        static final InheritedBody ABSENT=new InheritedBody(null,false),UNKNOWN=new InheritedBody(null,true);
        final Target target;final boolean unresolved;
        InheritedBody(Target target,boolean unresolved){this.target=target;this.unresolved=unresolved;}
    }
    /** Only public, exact-signature, non-generic concrete class bodies satisfy
     * an interface contract in this limited source domain. Unknown signatures,
     * abstract overrides and cycles stop the search rather than skipping a body. */
    private InheritedBody inheritedInterfaceBody(Type owner,Target contract,List<String> signature,Map<Type,InheritedBody> memo,int[] inspected,int depth){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        if(depth>limits.maxCallDepth||++inspected[0]>limits.maxPathsPerEntry)return InheritedBody.UNKNOWN;
        InheritedBody cached=memo.get(owner);if(cached!=null)return cached;
        // Mark before recursion to terminate even malformed cyclic source.
        memo.put(owner,InheritedBody.UNKNOWN);
        Target found=null;boolean possible=false;
        for(MethodTree method:owner.namedMethods(contract.method.getName())){
            if(++inspected[0]>limits.maxPathsPerEntry)return InheritedBody.UNKNOWN;
            if(method.getReturnType()==null)continue;
            if(method.getParameters().size()!=signature.size()){
                if(method.getParameters().stream().anyMatch(VariableTree::isVarArgs)&&signature.size()>=method.getParameters().size()-1)return InheritedBody.UNKNOWN;
                continue;
            }
            List<String> next=exactSignature(owner,method);
            if(next==null)return InheritedBody.UNKNOWN;
            if(!signature.equals(next))continue;
            if(possible)return InheritedBody.UNKNOWN;
            possible=true;
            Set<Modifier> flags=method.getModifiers().getFlags();
            if(!flags.contains(Modifier.PUBLIC)||flags.contains(Modifier.STATIC)||method.getBody()==null||!method.getTypeParameters().isEmpty()||!signature.stream().allMatch(name->sameDispatchType(contract.type.u,owner.u,name)))return InheritedBody.UNKNOWN;
            found=new Target(owner,method);
        }
        InheritedBody result;
        if(possible)result=new InheritedBody(found,false);
        else{
            Type parent=exactSuperclass(owner);
            result=parent!=null?inheritedInterfaceBody(parent,contract,signature,memo,inspected,depth+1):owner.c.getExtendsClause()==null?InheritedBody.ABSENT:InheritedBody.UNKNOWN;
        }
        memo.put(owner,result);return result;
    }
    /** 다른 타입의 private 또는 다른 패키지의 package-private 메서드는 연결하지 않는다. */
    private static boolean accessibleMethod(Type owner,Type caller,MethodTree method,int depth,Type receiver){
        Set<io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier> flags=method.getModifiers().getFlags();
        if(flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PRIVATE))return owner==caller&&depth==0;
        if(flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PUBLIC)||owner.c.getKind()==Tree.Kind.INTERFACE)return true;
        if(owner.u.pkg.equals(caller.u.pkg)&&owner.u.module.equals(caller.u.module)&&owner.u.pkg.equals(receiver.u.pkg)&&owner.u.module.equals(receiver.u.module))return true;
        // protected의 복합 수신자 규칙은 다른 패키지에서 임의 추정하지 않는다.
        return false;
    }
    static String overloadType(Unit unit,String type){
        if(unit.known.contains(type))return type;
        return type.matches("String|Boolean|Byte|Short|Integer|Long|Float|Double|Character|Object")?"java.lang."+type:type;
    }
    /** 선언 변수 및 리터럴의 정적 타입만 해석한다. null·동적 호출·형변환은 확정하지 않는다. */
    static String staticArgumentType(Type caller,ExpressionTree expression,Map<String,String> receivers){
        while(expression instanceof ParenthesizedTree)expression=((ParenthesizedTree)expression).getExpression();
        if(expression instanceof IdentifierTree||expression instanceof MemberSelectTree)return receivers.get(expression.toString());
        if(expression instanceof LiteralTree){Object value=((LiteralTree)expression).getValue();
            if(value instanceof String)return "java.lang.String";if(value instanceof Integer)return "int";if(value instanceof Long)return "long";
            if(value instanceof Boolean)return "boolean";if(value instanceof Character)return "char";if(value instanceof Float)return "float";if(value instanceof Double)return "double";
        }
        return null;
    }
    /** 모듈별 동명 선언과 외부 미확인 타입은 동일 타입으로 확정하지 않는다. */
    boolean sameDispatchType(Unit left,Unit right,String name){
        while(name.endsWith("[]"))name=name.substring(0,name.length()-2);
        List<Type> a=scopedTypes(left,name),b=scopedTypes(right,name);
        if(!a.isEmpty()||!b.isEmpty())return a.size()==1&&b.size()==1&&a.get(0)==b.get(0);
        return name.matches("boolean|byte|short|int|long|float|double|char|void|java\\.lang\\.(String|Object|Boolean|Byte|Short|Integer|Long|Float|Double|Character|Void)|java\\.math\\.(BigDecimal|BigInteger)");
    }
    /** 가변 인자는 선언 배열 타입으로 비교하고 제네릭·해석 불가 선언은 임의 연결하지 않는다. */
    List<String> exactSignature(Type owner,MethodTree method){
        List<String> types=new ArrayList<>();for(VariableTree parameter:method.getParameters()){
            String raw=variableType(parameter);if(raw.contains("<"))return null;
            String resolved=declaredTypes.resolve(owner.u,raw,Collections.emptyMap(),0);if(resolved==null)return null;types.add(resolved);
        }return types;
    }
    /** 현재 선언과 외부 선언의 정적 멤버 타입만 탐색한다. 다른 파일의 동명 중첩 타입을 추정하지 않는다. */
    String lexicalType(Type owner,String name){
        if(name.endsWith("[]"))return lexicalType(owner,name.substring(0,name.length()-2))+"[]";
        if(!name.matches("[A-Za-z_$][\\w$]*")){String resolved=declaredTypes.resolve(owner.u,name,Collections.emptyMap(),0);return resolved==null?owner.u.resolve(name):resolved;}
        String enclosing=owner.fq;
        while(!enclosing.isEmpty()){
            List<Type> candidates=scopedTypes(owner.u,enclosing+"."+name);
            if(candidates.size()==1&&candidates.get(0).u==owner.u)return candidates.get(0).fq;
            if(!candidates.isEmpty())return "<unresolved-local-type>";
            int dot=enclosing.lastIndexOf('.');if(dot<0)break;
            enclosing=enclosing.substring(0,dot);if(enclosing.equals(owner.u.pkg))break;
        }
        return owner.u.resolve(name);
    }
    /** 표준 Charset 상수의 수신 타입과 정적 import를 같은 선언 색인으로 확인한다. */
    boolean standardCharset(Type owner,ExpressionTree expression,Map<String,String> variables,java.util.function.Predicate<String> shadowed){
        ExpressionTree e=PathValueSemantics.unwrap(expression);
        String member,qualifier;
        if(e instanceof MemberSelectTree){
            MemberSelectTree select=(MemberSelectTree)e;member=select.getIdentifier();
            if(!StandardReceiver.charsetField(member))return false;
            qualifier=StandardReceiver.staticType(select.getExpression(),name->variables.containsKey(name)||shadowed.test(name),
                    name->lexicalType(owner,name));
        }else if(e instanceof IdentifierTree){
            member=((IdentifierTree)e).getName();
            if(!StandardReceiver.charsetField(member)||variables.containsKey(member)||shadowed.test(member)||index.shadowsValue(owner,member))return false;
            qualifier=index.importedValueOwner(owner.u,member,StandardReceiver.CHARSET_CONSTANTS);
        }else return false;
        return StandardReceiver.CHARSET_CONSTANTS.equals(qualifier)&&scopedTypes(owner.u,qualifier).isEmpty();
    }
}
