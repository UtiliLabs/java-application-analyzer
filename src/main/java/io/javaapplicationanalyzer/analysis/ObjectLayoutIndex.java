package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Run-owned immutable declaration layout. Heap allocations, field access,
 * record components and DTO direct-accessor recognition use the same slots.
 * Unsupported allocation layouts do not prevent inspection of declared accessors.
 * A layout is compiled at most once per declaration identity, including failures. */
final class ObjectLayoutIndex {
    static final class Slot {
        final VariableTree declaration;
        final Type owner;
        final String name,type,key;
        Slot(Type owner,VariableTree declaration,String type){this.owner=owner;this.declaration=declaration;this.name=declaration.getName();this.type=type;this.key=owner.fq+"#"+name;}
    }
    static final class Accessor {
        final Slot slot;
        /** Null only for a genuine implicit record accessor. */
        final MethodTree method;
        final String type;final Type owner;
        Accessor(Type owner,Slot slot,MethodTree method,String type){this.owner=owner;this.slot=slot;this.method=method;this.type=type;}
        /** 호출 선언 선택이 증명한 고정 인자 변환과 같은 접근자에만 슬롯 최적화를 허용한다. */
        boolean matches(InvocationResolver.Target target){
            return method==null||target!=null&&target.binding!=null&&!target.binding.expanded()
                    &&target.type==owner&&target.method==method;
        }
    }
    static final class Layout {
        final Type owner; final String concrete; final Map<String,String> typeBindings;
        final boolean allocationSupported,initializationSupported,unknownStaticInitializer;
        final Layout parent;
        final List<Slot> declaredSlots;
        final Map<String,Slot> fields,storage;
        final List<Slot> components;
        final Map<String,Accessor> getters,setters;
        Layout(Type owner,String concrete,Map<String,String> bindings,boolean initializationSupported,boolean unknownStaticInitializer,Layout parent,Map<String,Slot> fields,List<Slot> components,Map<String,Accessor> getters,Map<String,Accessor> setters){
            this.owner=owner;this.concrete=concrete;this.typeBindings=Collections.unmodifiableMap(new LinkedHashMap<>(bindings));this.initializationSupported=initializationSupported;this.allocationSupported=initializationSupported&&!owner.c.getModifiers().getFlags().contains(Modifier.ABSTRACT);this.unknownStaticInitializer=unknownStaticInitializer;
            this.parent=parent;List<Slot> declared=new ArrayList<>();for(Slot slot:fields.values())if(slot.owner==owner)declared.add(slot);this.declaredSlots=Collections.unmodifiableList(declared);
            this.fields=Collections.unmodifiableMap(fields);Map<String,Slot> all=new LinkedHashMap<>();if(parent!=null)all.putAll(parent.storage);for(Slot slot:declared)all.put(slot.key,slot);this.storage=Collections.unmodifiableMap(all);this.components=Collections.unmodifiableList(components);
            this.getters=Collections.unmodifiableMap(getters);this.setters=Collections.unmodifiableMap(setters);
        }
        Slot slot(String name){return fields.get(name);}
        Slot stored(String key){return storage.get(key);}
        Accessor getter(String name){return getters.get(name);}
        Accessor setter(String name){return setters.get(name);}
    }
    private final JavaDeclarationIndex declarations;
    private final InvocationResolver types;
    private final Map<Type,Layout> cache=new IdentityHashMap<>();
    private final Map<Type,Map<String,Layout>> concreteCache=new IdentityHashMap<>();
    private int concreteLayouts;
    ObjectLayoutIndex(JavaDeclarationIndex declarations,InvocationResolver types){this.declarations=Objects.requireNonNull(declarations);this.types=Objects.requireNonNull(types);}
    Layout resolve(Unit unit,String type){List<Type> choices=declarations.lookup(unit,TypeEnvironment.raw(type));return choices.size()==1?layout(choices.get(0),type):null;}
    /** 암묵 Object 외의 초기화 의존성이 없는 선언만 입력 독립 종료 증명에 사용한다. */
    boolean closedStaticInitialization(Type owner){
        return owner.c.getKind()==Tree.Kind.CLASS&&owner.c.getExtendsClause()==null&&owner.c.getImplementsClause().isEmpty()
                &&!layout(owner).unknownStaticInitializer;
    }
    /** 정적 초기화에서 코드 실행이 필요한 항목과 검증한 상수 초기값을 구분한다. */
    boolean staticInitializerResolved(Type owner){
        if(owner.c.getMembers().stream().anyMatch(x->x instanceof BlockTree&&((BlockTree)x).isStatic()))return false;
        Map<String,ValueFacts> constants=types.fieldConstants.of(owner);
        for(VariableTree field:owner.fields){
            if(field.getInitializer()!=null&&(field.getModifiers().getFlags().contains(Modifier.STATIC)
                    ||owner.c.getKind()==Tree.Kind.INTERFACE||owner.c.getKind()==Tree.Kind.ANNOTATION_TYPE)
                    &&!constants.containsKey(field.getName()))return false;
        }
        return true;
    }
    Layout allocation(Unit unit,String type){Layout layout=resolve(unit,type);return layout!=null&&layout.allocationSupported?layout:null;}
    private final Set<Type> compiling=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());
    Layout layout(Type type){
        Layout ready=cache.get(type);if(ready!=null)return ready;
        if(compiling.size()>=64||!compiling.add(type))return unsupported(type);
        try{Layout result=compile(type,type.fq,Collections.emptyMap());cache.put(type,result);return result;}finally{compiling.remove(type);}
    }
    Layout layout(Type type,String concrete){
        if(type.c.getTypeParameters().isEmpty())return layout(type);
        Map<String,String> env=TypeEnvironment.owner(type,concrete);if(!types.validOwner(type,env))return layout(type);
        String canonical=type.fq+"<"+String.join(",",env.values())+">";
        Map<String,Layout> uses=concreteCache.computeIfAbsent(type,k->new LinkedHashMap<>());Layout old=uses.get(canonical);if(old!=null)return old;
        if(compiling.size()>=64||!compiling.add(type))return unsupported(type);
        try{Layout result=compile(type,canonical,env);if(concreteLayouts<4096){uses.put(canonical,result);concreteLayouts++;}return result;}finally{compiling.remove(type);}
    }
    private static Layout unsupported(Type owner){return new Layout(owner,owner.fq,Collections.emptyMap(),false,true,null,Collections.emptyMap(),Collections.emptyList(),Collections.emptyMap(),Collections.emptyMap());}
    /** AutoCloseable에는 default 메서드나 인스턴스 초기화가 없다. 다른 인터페이스는 추측하지 않는다. */
    boolean standardResource(Type owner){
        if(owner.c.getImplementsClause().size()!=1)return false;
        String type=types.lexicalType(owner,owner.c.getImplementsClause().get(0).toString());
        if("AutoCloseable".equals(type)&&!owner.u.imports.containsKey(type)&&declarations.lookup(owner.u,type).isEmpty()){
            for(String prefix:owner.u.wildcard)if(!prefix.equals("java.lang")&&(owner.u.known.contains(prefix+"."+type)||owner.u.knownExternal.contains(prefix+"."+type)))return false;
            type="java.lang.AutoCloseable";
        }
        if(!"java.lang.AutoCloseable".equals(type)&&!"java.io.Closeable".equals(type))return false;
        return declarations.lookup(owner.u,type).isEmpty();
    }
    /** Resolve a resource's actual close declaration using the same concrete
     * layout and owner bindings as ordinary allocation. A nearer override
     * blocks the inherited body even if the override itself is unsupported. */
    static final class ResourceMethod {
        final Layout layout;final MethodTree method;
        ResourceMethod(Layout layout,MethodTree method){this.layout=layout;this.method=method;}
    }
    ResourceMethod resourceClose(Layout allocation){
        if(allocation==null||allocation.unknownStaticInitializer)return null;
        boolean contract=false;
        for(Layout current=allocation;current!=null;current=current.parent)if(standardResource(current.owner)){contract=true;break;}
        if(!contract)return null;
        for(Layout current=allocation;current!=null;current=current.parent){
            MethodTree selected=null;
            for(MethodTree method:current.owner.namedMethods("close")){
                if(!method.getParameters().isEmpty())continue;
                if(selected!=null||method.getReturnType()==null||!"void".equals(method.getReturnType().toString())||method.getBody()==null||!method.getModifiers().getFlags().contains(Modifier.PUBLIC)||method.getModifiers().getFlags().contains(Modifier.STATIC))return null;
                selected=method;
            }
            if(selected!=null)return new ResourceMethod(current,selected);
        }
        return null;
    }
    /** Interface declarations have no instance initialization. Admit a resolved
     * interface graph (including generic contracts and default bodies) only when
     * no interface fields or unmodeled members can introduce initialization effects. */
    private boolean inertInterfaces(Type owner){
        Deque<Type> pending=new ArrayDeque<>();Set<Type> seen=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());
        for(Tree ref:owner.c.getImplementsClause()){
            String name=types.lexicalType(owner,TypeEnvironment.raw(ref.toString()));
            List<Type> matches=declarations.lookup(owner.u,name);if(matches.size()!=1)return false;pending.add(matches.get(0));
        }
        while(!pending.isEmpty()){
            Type next=pending.removeFirst();if(!seen.add(next))continue;
            if(seen.size()>128||next.c.getKind()!=Tree.Kind.INTERFACE||!next.fields.isEmpty())return false;
            if(next.c.getMembers().stream().anyMatch(member->!(member instanceof MethodTree)))return false;
            for(Tree ref:next.c.getImplementsClause()){
                String name=types.lexicalType(next,TypeEnvironment.raw(ref.toString()));
                List<Type> matches=declarations.lookup(next.u,name);if(matches.size()!=1)return false;pending.add(matches.get(0));
            }
        }
        return true;
    }
    private Layout compile(Type owner,String concrete,Map<String,String> bindings){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        boolean supported=(owner.c.getKind()==Tree.Kind.CLASS||owner.c.getKind()==Tree.Kind.RECORD)
                &&(owner.c.getTypeParameters().isEmpty()||!bindings.isEmpty())
                &&(owner.c.getImplementsClause().isEmpty()||standardResource(owner)||inertInterfaces(owner));
        
        boolean unknownStatic=owner.c.getMembers().stream().anyMatch(member->member instanceof BlockTree&&((BlockTree)member).isStatic()),duplicate=false;
        Layout parent=null;
        Tree superclass=owner.c.getExtendsClause();
        if(superclass!=null){
            String name=types.resolveType(owner,superclass.toString(),bindings);List<Type> matches=declarations.lookup(owner.u,TypeEnvironment.raw(name));
            if(matches.size()==1&&matches.get(0).c.getKind()==Tree.Kind.CLASS){
                parent=layout(matches.get(0),name);supported&=parent.initializationSupported;unknownStatic|=parent.unknownStaticInitializer;
            }else if(!matches.isEmpty()||!"java.lang.Object".equals(name))supported=false;
        }
        Map<String,Slot> fields=new LinkedHashMap<>();List<Slot> components=new ArrayList<>();
        if(parent!=null)fields.putAll(parent.fields);
        for(VariableTree field:owner.fields){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            if(field.getModifiers().getFlags().contains(Modifier.STATIC)){
                if(field.getInitializer()!=null&&!(field.getInitializer() instanceof LiteralTree)
                        &&!types.fieldConstants.of(owner).containsKey(field.getName()))unknownStatic=true;
                continue;
            }
            String type=field.getType()==null?"<unresolved-field-type>":Objects.toString(types.resolveType(owner,field.getType().toString(),bindings),"<unresolved-field-type>");
            Slot slot=new Slot(owner,field,type);
            Slot previous=fields.put(slot.name,slot);if(previous!=null&&previous.owner==owner)duplicate=true;
            if(field.isRecordComponent())components.add(slot);
            if(!RuntimeTypeRelations.immutableScalar(type)&&declarations.lookup(owner.u,TypeEnvironment.raw(type)).size()!=1&&!types.knownType(owner,type))supported=false;
        }
        // Malformed duplicate fields cannot be resolved by traversal order.
        if(duplicate)return unsupported(owner);
        Map<String,MethodTree> zero=new LinkedHashMap<>(),one=new LinkedHashMap<>();Set<String> ambiguousZero=new HashSet<>(),ambiguousOne=new HashSet<>();
        for(MethodTree method:owner.methods){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            int arity=method.getParameters().size();if(arity>1)continue;
            Map<String,MethodTree> byName=arity==0?zero:one;Set<String> ambiguous=arity==0?ambiguousZero:ambiguousOne;
            if(byName.putIfAbsent(method.getName(),method)!=null)ambiguous.add(method.getName());
        }
        Map<String,Accessor> getters=new LinkedHashMap<>(),setters=new LinkedHashMap<>();
        for(Map.Entry<String,MethodTree> entry:zero.entrySet()){
            MethodTree method=entry.getValue();if(ambiguousZero.contains(entry.getKey())||!direct(method)||!(method.getBody().getStatements().get(0) instanceof ReturnTree))continue;
            String name=fieldReference(((ReturnTree)method.getBody().getStatements().get(0)).getExpression());Slot field=fields.get(name);
            if(field!=null&&accessible(field.owner,owner,field.declaration.getModifiers().getFlags()))getters.put(entry.getKey(),new Accessor(owner,field,method,Objects.toString(types.resolveType(owner,method.getReturnType().toString(),bindings),"<unresolved-field-type>")));
        }
        for(Slot component:components)if(!zero.containsKey(component.name))getters.put(component.name,new Accessor(owner,component,null,component.type));
        for(Map.Entry<String,MethodTree> entry:one.entrySet()){
            MethodTree method=entry.getValue();if(ambiguousOne.contains(entry.getKey())||!direct(method)||!"void".equals(method.getReturnType().toString())||method.getParameters().get(0).getType()==null||method.getParameters().get(0).isVarArgs())continue;
            List<ConstructorResolver.Assignment> plan=ConstructorResolver.assignments(method);
            if(plan==null||plan.size()!=1||plan.get(0).field==null||plan.get(0).source!=0)continue;
            Slot field=fields.get(plan.get(0).field);if(field!=null&&accessible(field.owner,owner,field.declaration.getModifiers().getFlags()))setters.put(entry.getKey(),new Accessor(owner,field,method,Objects.toString(types.resolveType(owner,method.getParameters().get(0).getType().toString(),bindings),"<unresolved-field-type>")));
        }
        // Only inherit accessors whose name is not redeclared at this level. The
        // declaring slot retains its owner for access checks and conversions.
        if(parent!=null){
            for(Map.Entry<String,Accessor> e:parent.getters.entrySet())if(owner.namedMethods(e.getKey()).isEmpty()&&inheritable(e.getValue(),owner))getters.putIfAbsent(e.getKey(),e.getValue());
            for(Map.Entry<String,Accessor> e:parent.setters.entrySet())if(owner.namedMethods(e.getKey()).isEmpty()&&inheritable(e.getValue(),owner))setters.putIfAbsent(e.getKey(),e.getValue());
        }
        return new Layout(owner,concrete,bindings,supported,unknownStatic,parent,fields,components,getters,setters);
    }
    private static boolean inheritable(Accessor accessor,Type child){
        if(accessor.method==null)return false;
        Set<Modifier> flags=accessor.method.getModifiers().getFlags();
        return !flags.contains(Modifier.PRIVATE)&&(flags.contains(Modifier.PUBLIC)||flags.contains(Modifier.PROTECTED)||accessible(accessor.owner,child,flags));
    }
    private static boolean direct(MethodTree method){return method.getReturnType()!=null&&!method.getModifiers().getFlags().contains(Modifier.STATIC)&&method.getBody()!=null&&method.getBody().getStatements().size()==1;}
    private static String fieldReference(ExpressionTree expression){
        if(expression instanceof IdentifierTree)return ((IdentifierTree)expression).getName();
        if(expression instanceof MemberSelectTree){MemberSelectTree member=(MemberSelectTree)expression;
            if(member.getExpression() instanceof IdentifierTree&&((IdentifierTree)member.getExpression()).getName().equals("this"))return member.getIdentifier();
        }
        return null;
    }
    static boolean accessible(Type owner,Type caller,Set<Modifier> flags){
        if(flags.contains(Modifier.PUBLIC))return true;
        if(!owner.u.module.equals(caller.u.module)||!owner.u.pkg.equals(caller.u.pkg))return false;
        if(!flags.contains(Modifier.PRIVATE))return true;
        return owner.u==caller.u&&owner.localName.split("\\.",2)[0].equals(caller.localName.split("\\.",2)[0]);
    }
}
