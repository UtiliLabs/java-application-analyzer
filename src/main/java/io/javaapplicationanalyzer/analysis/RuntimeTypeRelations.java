package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import java.util.*;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

/** 공통 배열 참조 타입 관계. 모호한 선언과 외부 상속은 확정하지 않는다. */
final class RuntimeTypeRelations {
    enum Relation { YES, NO, UNKNOWN }
    private static final Set<String> PRIMITIVES=new HashSet<>(Arrays.asList("boolean","byte","short","char","int","long","float","double"));
    static boolean primitive(String type){return PRIMITIVES.contains(type);}
    /** 변경 가능한 객체 슬롯과 불변 스칼라 값의 공통 타입 분류. */
    static boolean immutableScalar(String type){
        return type!=null&&(type.equals("java.math.BigDecimal")||type.equals("java.math.BigInteger")||type.replace("java.lang.","").matches("String|boolean|Boolean|byte|Byte|short|Short|int|Integer|long|Long|float|Float|double|Double|char|Character"));
    }
    /** 리터럴의 boxing 후 타입만 반환한다. 실제 내용은 보존하지 않는다. */
    static String boxedLiteral(ExpressionTree expression){
        ExpressionTree e=PathValueSemantics.unwrap(expression);
        if(!(e instanceof LiteralTree))return null;
        Object value=((LiteralTree)e).getValue();
        if(value instanceof String||value instanceof Integer||value instanceof Long||value instanceof Boolean||value instanceof Character||value instanceof Float||value instanceof Double)return "java.lang."+value.getClass().getSimpleName();
        return null;
    }
    private final JavaDeclarationIndex index;
    private final TypeHierarchy hierarchy;
    private final InvocationResolver resolver;
    private CaptureTypes.Bounds capture(String type){return resolver.captureBounds(type);}
    RuntimeTypeRelations(JavaDeclarationIndex index,TypeHierarchy hierarchy,InvocationResolver resolver){this.index=Objects.requireNonNull(index);this.hierarchy=Objects.requireNonNull(hierarchy);this.resolver=Objects.requireNonNull(resolver);}
    private Object symbol(Unit unit,String name){
        if(name==null||unit==null||name.startsWith("<"))return null;
        if(PRIMITIVES.contains(name))return name;
        String raw=TypeEnvironment.raw(name);
        String resolved=unit.resolve(raw);
        List<Type> local=index.lookup(unit,resolved);
        if(local.size()==1)return local.get(0);
        if(!local.isEmpty())return null;
        if(PlatformTypeHierarchy.contains(resolved))return resolved;
        if(resolved.equals(raw)&&!raw.contains(".")&&!unit.imports.containsKey(raw)&&PlatformTypeHierarchy.contains("java.lang."+raw)){
            for(String p:unit.wildcard)if(!p.equals("java.lang")&&(unit.known.contains(p+"."+raw)||unit.knownExternal.contains(p+"."+raw)))return null;
            return "java.lang."+raw;
        }
        return null;
    }
    String scalarDeclaration(Unit unit,String type){if(type!=null&&type.contains("<"))return type;Object resolved=symbol(unit,type);return resolved instanceof String?(String)resolved:type;}
    boolean known(Unit unit,String type){return known(unit,type,0);}
    private boolean known(Unit unit,String type,int depth){
        if(type==null||depth>32)return false;
        if(CaptureTypes.token(type))return capture(type)!=null;
        List<String> bounds=TypeEnvironment.intersection(type);
        if(!bounds.isEmpty()){for(String bound:bounds)if(primitive(bound)||!known(unit,bound,depth+1))return false;return true;}
        if(type.endsWith("[]"))return known(unit,type.substring(0,type.length()-2),depth+1);
        if(type.equals("?"))return true;
        if(type.startsWith("? extends ")||type.startsWith("? super "))return known(unit,type.substring(type.startsWith("? extends ")?10:8),depth+1);
        Object declaration=symbol(unit,type);if(declaration==null)return false;
        if(declaration instanceof String&&!primitive(type)&&!PlatformTypeHierarchy.validUse((String)declaration,type))return false;
        List<String> arguments=DeclaredTypeResolver.typeArguments(type);
        if(type.contains("<")){if(arguments==null)return false;if(declaration instanceof Type&&((Type)declaration).c.getTypeParameters().size()!=arguments.size())return false;
            for(String argument:arguments)if(primitive(argument)||!known(unit,argument,depth+1))return false;}
        return true;
    }
    /** Enumerate the known supertype lattice without inventing external edges. */
    Set<String> inferenceSupertypes(Unit unit,String type){
        Set<String> result=new LinkedHashSet<>();if(type==null)return result;Deque<String> pending=new ArrayDeque<>();pending.add(type);
        while(!pending.isEmpty()){
            String next=pending.removeFirst();if(!result.add(next))continue;if(result.size()>256)return Collections.singleton(type);
            pending.addAll(directInferenceParents(unit,next,0));
        }
        return result;
    }
    private List<String> directInferenceParents(Unit unit,String type,int depth){
        List<String> parents=new ArrayList<>();
        if(depth>32)return parents;
        CaptureTypes.Bounds captured=capture(type);if(captured!=null){parents.add(captured.upper);return parents;}
        List<String> intersection=TypeEnvironment.intersection(type);if(!intersection.isEmpty()){parents.addAll(intersection);return parents;}
        if(type.endsWith("[]")){
            Collections.addAll(parents,"java.lang.Object","java.lang.Cloneable","java.io.Serializable");
            String component=type.substring(0,type.length()-2);
            if(!primitive(component)&&known(unit,component))for(String parent:directInferenceParents(unit,component,depth+1))parents.add(parent+"[]");
            return parents;
        }
        Object declaration=symbol(unit,type);
        if(declaration instanceof String)parents.addAll(PlatformTypeHierarchy.parents((String)declaration,type));
        else if(declaration instanceof Type){Type owner=(Type)declaration;Map<String,String> bindings=TypeEnvironment.owner(owner,type);
            if(bindings!=null){List<io.javaapplicationanalyzer.analysis.syntax.Syntax.Tree> edges=new ArrayList<>(owner.c.getImplementsClause());if(owner.c.getExtendsClause()!=null)edges.add(owner.c.getExtendsClause());
                for(io.javaapplicationanalyzer.analysis.syntax.Syntax.Tree edge:edges){String parent=resolver.resolveType(owner,edge.toString(),bindings);if(parent!=null&&known(unit,parent))parents.add(parent);}}
            parents.add("java.lang.Object");
        }
        return parents;
    }
    /** Project to a known platform declaration using only proven source and
     * platform edges. Ambiguous or raw projections remain unresolved. */
    String projectStandard(Unit targetUnit,String target,Unit sourceUnit,String actual){
        Object declaration=symbol(targetUnit,target);
        if(!(declaration instanceof String)||!PlatformTypeHierarchy.contains((String)declaration))return null;
        String selected=null;
        for(String candidate:inferenceSupertypes(sourceUnit,actual))if(declaration.equals(symbol(sourceUnit,candidate))){
            if(selected!=null&&!selected.equals(candidate))return null;
            selected=candidate;
        }
        return selected;
    }
    /** Non-constant assignment conversion used by declared slot transfers. */
    Relation assignment(Unit targetUnit,String target,Unit sourceUnit,String source){
        if(target==null||source==null||target.startsWith("<")||source.startsWith("<"))return Relation.UNKNOWN;
        boolean t=primitive(target),s=primitive(source);
        if(t&&s)return ScalarConversion.widening(source,target)?Relation.YES:Relation.NO;
        if(t){String unboxed=ScalarConversion.primitive(scalarDeclaration(sourceUnit,source));return unboxed==null?(known(sourceUnit,source)?Relation.NO:Relation.UNKNOWN):ScalarConversion.widening(unboxed,target)?Relation.YES:Relation.NO;}
        if(s){String boxed=ScalarConversion.wrapper(source);return boxed==null?Relation.NO:assignable(targetUnit,target,sourceUnit,boxed);}
        return assignable(targetUnit,target,sourceUnit,source);
    }
    Relation assignable(Unit targetUnit,String target,Unit actualUnit,String actual){return assignable(targetUnit,target,actualUnit,actual,0);}
    static final class CaptureWitness {
        final List<CaptureWitness> pending;
        final Unit scope;
        final String type;
        private CaptureWitness(Unit scope,String type,List<CaptureWitness> pending){this.scope=scope;this.type=type;this.pending=pending;}
        private CaptureWitness(Unit scope,String type){this(scope,type,Collections.emptyList());}
    }
    /** 선언 변환이 확정된 호출에서 실제 Heap 참조가 캡처의 가능한 구체화인지 확인한다.
     * 캡처 사이의 선언적 동일성이나 대입 변환은 바꾸지 않는다. */
    boolean capturedInput(Unit formalScope,String formal,Unit originScope,String origin,Map<String,CaptureWitness> witnesses){
        if(formal==null||formal.indexOf('#')<0||!known(originScope,origin))return false;
        Map<String,CaptureWitness> trial=new HashMap<>(witnesses);
        if(!capturedInput(formalScope,formal,originScope,origin,trial,false,0))return false;
        witnesses.putAll(trial);return true;
    }
    private boolean capturedInput(Unit formalScope,String formal,Unit originScope,String origin,Map<String,CaptureWitness> witnesses,boolean invariant,int depth){
        if(depth>32||formal==null||origin==null)return false;
        CaptureTypes.Bounds bound=capture(formal);
        if(bound!=null){
            if(formal.equals(origin))return true;
            if(origin.startsWith("?")||capture(origin)!=null||primitive(origin)
                    ||assignable(bound.scope,bound.upper,originScope,origin)!=Relation.YES
                    ||bound.lower!=null&&assignable(originScope,origin,bound.scope,bound.lower)!=Relation.YES)return false;
            CaptureWitness prior=witnesses.get(formal);
            if(prior!=null&&prior.type!=null){
                return (invariant?sameArgument(prior.scope,prior.type,originScope,origin,0)
                        :assignable(prior.scope,prior.type,originScope,origin))==Relation.YES;
            }
            if(invariant){
                if(prior!=null)for(CaptureWitness observation:prior.pending)
                    if(assignable(originScope,origin,observation.scope,observation.type)!=Relation.YES)return false;
                witnesses.put(formal,new CaptureWitness(originScope,origin));
            }else{
                // 값이 먼저 평가되고 같은 캡처를 가진 컨테이너가 뒤에 전달될 수도 있다.
                List<CaptureWitness> pending=prior==null?new ArrayList<>():new ArrayList<>(prior.pending);
                pending.add(new CaptureWitness(originScope,origin));
                witnesses.put(formal,new CaptureWitness(null,null,pending));
            }
            return true;
        }
        if(formal.indexOf('#')<0)return (invariant?sameArgument(formalScope,formal,originScope,origin,0):assignable(formalScope,formal,originScope,origin))==Relation.YES;
        if(formal.endsWith("[]"))return origin.endsWith("[]")&&capturedInput(formalScope,formal.substring(0,formal.length()-2),
                originScope,origin.substring(0,origin.length()-2),witnesses,invariant,depth+1);
        List<String> args=DeclaredTypeResolver.typeArguments(formal);
        if(args==null)return false;
        Object declaration=symbol(formalScope,formal),value=symbol(originScope,origin);
        if(declaration==null||value==null)return false;
        String projected=origin;
        if(!declaration.equals(value)){
            if(invariant)return false;
            projected=declaration instanceof String?projectStandard(formalScope,formal,originScope,origin)
                    :value instanceof Type?TypeEnvironment.project(resolver,(Type)value,origin,(Type)declaration):null;
        }
        List<String> actual=DeclaredTypeResolver.typeArguments(projected);
        if(actual==null||args.size()!=actual.size())return false;
        for(int i=0;i<args.size();i++){
            String expected=args.get(i),observed=actual.get(i);
            if(expected.startsWith("?")){
                if(containsArgument(formalScope,expected,originScope,observed,depth+1)!=Relation.YES)return false;
            }else if(!capturedInput(formalScope,expected,originScope,observed,witnesses,true,depth+1))return false;
        }
        return true;
    }
    /** A JVM checkcast or aastore checks the reified class, not a generic
     * argument. Static conversions must still compare the full declared type. */
    Relation runtimeAssignable(Unit targetUnit,String target,Unit actualUnit,String actual){
        if(target==null||actual==null)return Relation.UNKNOWN;
        // An intersection checkcast must satisfy every reified bound, not just the first.
        List<String> bounds=TypeEnvironment.intersection(target);
        if(!bounds.isEmpty()){
            boolean uncertain=false;for(String bound:bounds){Relation r=runtimeAssignable(targetUnit,bound,actualUnit,actual);if(r==Relation.NO)return r;uncertain|=r==Relation.UNKNOWN;}
            return uncertain?Relation.UNKNOWN:Relation.YES;
        }
        if(capture(target)!=null||capture(actual)!=null||!TypeEnvironment.intersection(actual).isEmpty()){
            return assignable(targetUnit,target,actualUnit,actual)==Relation.YES?Relation.YES:Relation.UNKNOWN;
        }
        return assignable(targetUnit,erasure(target),actualUnit,erasure(actual));
    }
    private static String erasure(String type){
        if(type==null||!TypeEnvironment.intersection(type).isEmpty())return null;
        int dimension=0;while(type.endsWith("[]")){if(++dimension>32)return null;type=type.substring(0,type.length()-2);}
        StringBuilder erased=new StringBuilder(TypeEnvironment.raw(type));
        while(dimension-->0)erased.append("[]");return erased.toString();
    }
    private Relation containsArgument(Unit tu,String target,Unit au,String actual,int depth){
        if(depth>32)return Relation.UNKNOWN;
        if(target.equals("?"))return Relation.YES;
        if(target.startsWith("? extends ")){
            String bound=target.substring(10);
            if(actual.equals("?")||actual.startsWith("? super "))return assignable(tu,bound,au,"java.lang.Object",depth+1);
            return assignable(tu,bound,au,actual.startsWith("? extends ")?actual.substring(10):actual,depth+1);
        }
        if(target.startsWith("? super ")){
            if(actual.equals("?")||actual.startsWith("? extends "))return Relation.NO;
            return assignable(au,actual.startsWith("? super ")?actual.substring(8):actual,tu,target.substring(8),depth+1);
        }
        if(actual.startsWith("?"))return Relation.NO;
        return sameArgument(tu,target,au,actual,depth+1);
    }
    Relation sameArgument(Unit tu,String target,Unit au,String actual,int depth){
        if(depth>32||target==null||actual==null)return Relation.UNKNOWN;
        if(CaptureTypes.token(target)||CaptureTypes.token(actual))return target.equals(actual)&&capture(target)!=null?Relation.YES:Relation.NO;
        List<String> ti=TypeEnvironment.intersection(target),ai=TypeEnvironment.intersection(actual);
        if(!ti.isEmpty()||!ai.isEmpty()){
            if(ti.size()!=ai.size())return Relation.NO;boolean unknown=false;
            for(String bound:ti){boolean matched=false,uncertain=false;for(String other:ai){Relation r=sameArgument(tu,bound,au,other,depth+1);matched|=r==Relation.YES;uncertain|=r==Relation.UNKNOWN;}if(!matched&&!uncertain)return Relation.NO;unknown|=!matched;}
            return unknown?Relation.UNKNOWN:Relation.YES;
        }
        if(target.startsWith("?")||actual.startsWith("?")){
            if(target.equals("?")&&actual.equals("?"))return Relation.YES;
            if(target.startsWith("? extends ")&&actual.startsWith("? extends "))return sameArgument(tu,target.substring(10),au,actual.substring(10),depth+1);
            if(target.startsWith("? super ")&&actual.startsWith("? super "))return sameArgument(tu,target.substring(8),au,actual.substring(8),depth+1);
            if(target.equals("?")&&actual.startsWith("? extends "))return sameArgument(tu,"java.lang.Object",au,actual.substring(10),depth+1);
            if(actual.equals("?")&&target.startsWith("? extends "))return sameArgument(tu,target.substring(10),au,"java.lang.Object",depth+1);
            return Relation.NO;
        }
        if(target.endsWith("[]")&&actual.endsWith("[]"))return sameArgument(tu,target.substring(0,target.length()-2),au,actual.substring(0,actual.length()-2),depth+1);
        if(target.endsWith("[]")||actual.endsWith("[]"))return Relation.NO;
        Object t=symbol(tu,target),a=symbol(au,actual);
        if(t==null||a==null)return externalIdentity(tu,target,au,actual,t,a);
        if(!t.equals(a))return Relation.NO;
        List<String> left=DeclaredTypeResolver.typeArguments(target),right=DeclaredTypeResolver.typeArguments(actual);
        if(left==null||right==null)return left==null&&right==null?Relation.YES:Relation.UNKNOWN;
        if(left.size()!=right.size())return Relation.UNKNOWN;
        for(int i=0;i<left.size();i++){
            Relation match=sameArgument(tu,left.get(i),au,right.get(i),depth+1);
            if(match!=Relation.YES)return match;
        }
        return Relation.YES;
    }
    private Relation assignable(Unit tu,String target,Unit au,String actual,int depth){
        if(target==null||actual==null||depth>32)return Relation.UNKNOWN;
        CaptureTypes.Bounds tc=capture(target),ac=capture(actual);
        if(tc!=null||ac!=null){
            if(tc!=null&&ac!=null&&target.equals(actual))return Relation.YES;
            if(tc!=null){
                if(primitive(actual))return Relation.NO;
                // T extends S에서 캡처한 T는 같은 선언 사용의 S에 대입할 수 있다.
                // 상한의 문자열이 같다는 이유로 별개의 캡처를 동일시하지 않는다.
                Relation upper=capturedSupertype(target,actual);
                if(upper==Relation.YES||tc.lower==null)return upper;
                Relation lower=assignable(tc.scope,tc.lower,au,actual,depth+1);
                return lower==Relation.NO?upper:lower;
            }
            return assignable(tu,target,ac.scope,ac.upper,depth+1);
        }
        List<String> ti=TypeEnvironment.intersection(target),ai=TypeEnvironment.intersection(actual);
        if(!ti.isEmpty()){
            boolean unknown=false;for(String bound:ti){Relation relation=assignable(tu,bound,au,actual,depth+1);if(relation==Relation.NO)return Relation.NO;unknown|=relation==Relation.UNKNOWN;}return unknown?Relation.UNKNOWN:Relation.YES;
        }
        if(!ai.isEmpty()){
            boolean unknown=false;for(String bound:ai){Relation relation=assignable(tu,target,au,bound,depth+1);if(relation==Relation.YES)return Relation.YES;unknown|=relation==Relation.UNKNOWN;}return unknown?Relation.UNKNOWN:Relation.NO;
        }
        boolean ta=target.endsWith("[]"),aa=actual.endsWith("[]");
        if(ta&&aa)return assignable(tu,target.substring(0,target.length()-2),au,actual.substring(0,actual.length()-2),depth+1);
        Object t=ta?null:symbol(tu,target),a=aa?null:symbol(au,actual);
        if(aa){if(t==null)return Relation.UNKNOWN;return t.equals("java.lang.Object")||t.equals("java.lang.Cloneable")||t.equals("java.io.Serializable")?Relation.YES:Relation.NO;}
        if(ta)return a==null?Relation.UNKNOWN:Relation.NO;
        if(t==null||a==null)return externalIdentity(tu,target,au,actual,t,a);
        if(t instanceof String&&!primitive(target)&&!PlatformTypeHierarchy.validUse((String)t,target)||a instanceof String&&!primitive(actual)&&!PlatformTypeHierarchy.validUse((String)a,actual))return Relation.UNKNOWN;
        if(target.contains("<")){
            String projected=t instanceof String?projectStandard(tu,target,au,actual):a instanceof Type?TypeEnvironment.project(resolver,(Type)a,actual,(Type)t):null;
            if(projected==null)return assignable(tu,erasure(target),au,erasure(actual),depth+1)==Relation.NO?Relation.NO:Relation.UNKNOWN;
            List<String> expected=DeclaredTypeResolver.typeArguments(target),observed=DeclaredTypeResolver.typeArguments(projected);
            if(expected==null||observed==null)return Relation.UNKNOWN;
            if(expected.size()!=observed.size())return Relation.UNKNOWN;
            boolean uncertain=false;
            for(int i=0;i<expected.size();i++){
                Relation argument=containsArgument(tu,expected.get(i),au,observed.get(i),depth+1);
                if(argument==Relation.NO)return Relation.NO; // declared-type conversion, not a JVM cast
                uncertain|=argument==Relation.UNKNOWN;
            }
            return uncertain?Relation.UNKNOWN:Relation.YES;
        }
        if(t.equals(a))return Relation.YES;
        if(PRIMITIVES.contains(t)||PRIMITIVES.contains(a))return Relation.NO;
        if(t.equals("java.lang.Object"))return Relation.YES;
        if(a instanceof String)return t instanceof String&&PlatformTypeHierarchy.rawAssignable((String)t,(String)a)?Relation.YES:Relation.NO;
        if(t instanceof String&&((String)t).matches("java[.]lang[.](String|Boolean|Character|Byte|Short|Integer|Long|Float|Double)"))return Relation.NO;
        if(!(t instanceof Type))return projectStandard(tu,target,au,actual)!=null?Relation.YES:Relation.UNKNOWN;
        Set<Type> seen=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());
        Deque<Type> pending=new ArrayDeque<>();pending.add((Type)a);boolean incomplete=false;
        while(!pending.isEmpty()){
            Type next=pending.removeFirst();if(!seen.add(next))continue;
            if(seen.size()>256)return Relation.UNKNOWN;
            if(next==t)return Relation.YES;
            TypeHierarchy.Parents parents=hierarchy.parents(next);incomplete|=parents.unresolved;pending.addAll(parents.exact);
        }
        if(incomplete&&a instanceof Type&&TypeEnvironment.project(resolver,(Type)a,actual,(Type)t)!=null)return Relation.YES;
        return incomplete?Relation.UNKNOWN:Relation.NO;
    }

    /** 알려진 외부 선언의 동일성은 상속·런타임 구현 추정 없이 대조한다. */
    private static Relation externalIdentity(Unit to,String target,Unit from,String actual,Object t,Object a){
        if(t!=null||a!=null||to==null||from==null||target.contains("<")||actual.contains("<"))return Relation.UNKNOWN;
        String left=to.resolve(target),right=from.resolve(actual);
        return left.equals(right)&&to.knownExternal.contains(left)&&from.knownExternal.contains(right)?Relation.YES:Relation.UNKNOWN;
    }

    /** 종속 캡처의 상한과 교차 타입을 따라 같은 캡처 선언에 도달하는지 판정한다. */
    private Relation capturedSupertype(String target,String actual){
        Deque<String> pending=new ArrayDeque<>();
        Set<String> seen=new HashSet<>();
        pending.add(actual);
        while(!pending.isEmpty()){
            String value=pending.removeFirst();
            if(target.equals(value))return Relation.YES;
            if(!seen.add(value))continue;
            if(seen.size()>32)return Relation.UNKNOWN;
            CaptureTypes.Bounds bounds=capture(value);
            if(bounds!=null)pending.addLast(bounds.upper);
            else pending.addAll(TypeEnvironment.intersection(value));
        }
        return Relation.NO;
    }
}
