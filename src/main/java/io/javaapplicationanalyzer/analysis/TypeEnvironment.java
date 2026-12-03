package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Immutable invocation/declaring-class type substitutions. Unsupported inference
 * stays unresolved; substitutions never change an allocation's identity. */
final class TypeEnvironment {
    private TypeEnvironment(){}
    static String substitute(String syntax,Map<String,String> bindings){
        if(syntax==null||bindings.isEmpty())return syntax;
        java.util.regex.Matcher tokens=java.util.regex.Pattern.compile("[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*").matcher(syntax);
        StringBuffer result=new StringBuffer();
        while(tokens.find())tokens.appendReplacement(result,java.util.regex.Matcher.quoteReplacement(bindings.getOrDefault(tokens.group(),tokens.group())));
        tokens.appendTail(result);return result.toString();
    }
    /** Top-level intersection bounds are internal static types, never an
     * allocated runtime class or a fabricated concrete type. */
    static List<String> intersection(String syntax){
        if(syntax==null||syntax.indexOf('&')<0)return Collections.emptyList();
        List<String> result=new ArrayList<>();int level=0,start=0;
        for(int i=0;i<syntax.length();i++){
            char c=syntax.charAt(i);if(c=='<')level++;else if(c=='>')level--;else if(c=='&'&&level==0){String bound=syntax.substring(start,i).trim();if(bound.isEmpty()||result.size()>=16)return Collections.emptyList();result.add(bound);start=i+1;}
        }
        if(result.isEmpty()||level!=0)return Collections.emptyList();String last=syntax.substring(start).trim();if(last.isEmpty())return Collections.emptyList();result.add(last);return result;
    }
    static String raw(String syntax){
        if(syntax==null||!intersection(syntax).isEmpty())return syntax;
        int rank=0;while(syntax.endsWith("[]")){rank++;syntax=syntax.substring(0,syntax.length()-2);}
        int i=syntax.indexOf('<');StringBuilder out=new StringBuilder(i<=0?syntax:syntax.substring(0,i));
        while(rank-->0)out.append("[]");return out.toString();
    }
    static Map<String,String> owner(Type owner,String concrete){
        List<TypeParameterTree> parameters=owner.c.getTypeParameters();
        if(parameters.isEmpty())return Collections.emptyMap();
        List<String> arguments=concrete==null?null:DeclaredTypeResolver.typeArguments(concrete);
        if(arguments==null||arguments.size()!=parameters.size())return null;
        Map<String,String> result=new LinkedHashMap<>();
        for(int i=0;i<parameters.size();i++)result.put(parameters.get(i).getName(),arguments.get(i));
        return Collections.unmodifiableMap(result);
    }
    /** Resolve the concrete declaration along source superclass/interface edges.
     * Competing instantiations are not merged into a fabricated type. */
    static String project(InvocationResolver resolver,Type source,String concrete,Type destination){
        if(concrete==null)return null;
        Map<Type,String> found=new IdentityHashMap<>();Deque<Type> owners=new ArrayDeque<>();Deque<String> uses=new ArrayDeque<>();
        owners.add(source);uses.add(concrete);int steps=0;
        while(!owners.isEmpty()){
            if(++steps>256)return null;
            Type owner=owners.removeFirst();String use=uses.removeFirst();String previous=found.putIfAbsent(owner,use);
            if(previous!=null){if(!previous.equals(use))return null;continue;}
            Map<String,String> env=owner(owner,use);if(env==null)continue;
            List<Tree> parents=new ArrayList<>(owner.c.getImplementsClause());if(owner.c.getExtendsClause()!=null)parents.add(owner.c.getExtendsClause());
            for(Tree edge:parents){String parent=resolver.resolveType(owner,edge.toString(),env);if(parent==null)continue;
                Type next=resolver.uniqueType(owner,raw(parent));if(next!=null){owners.add(next);uses.add(parent);}}
        }
        return found.get(destination);
    }
    static boolean validOwner(InvocationResolver resolver,RuntimeTypeRelations relations,Type owner,Map<String,String> env){
        if(env==null)return false;
        for(TypeParameterTree p:owner.c.getTypeParameters()){
            String value=env.get(p.getName());if(value==null||value.startsWith("<")||value.startsWith("?")||RuntimeTypeRelations.primitive(value)||!relations.known(owner.u,value))return false;
            for(Tree bound:p.getBounds()){String expected=resolver.resolveType(owner,bound.toString(),env);if(expected==null||relations.assignable(owner.u,expected,owner.u,value)!=RuntimeTypeRelations.Relation.YES)return false;}
        }return true;
    }
    /** Compare declaration signatures before invocation inference. Method type
     * variables have positional identities, independent of their spelling or
     * the concrete values inferred for this invocation. */
    static boolean equivalentSignature(InvocationResolver resolver,InvocationResolver.Target a,InvocationResolver.Target b){
        List<TypeParameterTree> ap=a.method.getTypeParameters(),bp=b.method.getTypeParameters();
        if(!a.method.getName().equals(b.method.getName())||ap.size()!=bp.size()||a.method.getParameters().size()!=b.method.getParameters().size())return false;
        Map<String,String> ae=new LinkedHashMap<>(a.ownerTypes),be=new LinkedHashMap<>(b.ownerTypes);
        for(int i=0;i<ap.size();i++){String id="<method-variable-"+i+">";ae.put(ap.get(i).getName(),id);be.put(bp.get(i).getName(),id);}
        for(int i=0;i<ap.size();i++){
            List<? extends Tree> ab=ap.get(i).getBounds(),bb=bp.get(i).getBounds();
            if(ab.size()!=bb.size())return false;
            for(int j=0;j<ab.size();j++)if(!sameSymbolic(resolver,a.type,ab.get(j).toString(),ae,b.type,bb.get(j).toString(),be))return false;
        }
        for(int i=0;i<a.method.getParameters().size();i++){
            VariableTree x=a.method.getParameters().get(i),y=b.method.getParameters().get(i);
            if(x.getType()==null||y.getType()==null||!sameSymbolic(resolver,a.type,x.getType().toString(),ae,b.type,y.getType().toString(),be))return false;
        }
        return true;
    }
    /** JLS subsignature: either identical adapted declaration signatures or a
     * non-generic declaration matching the erasure of the inherited signature.
     * Never compare erased forms on both sides: List<String> and List<Integer>
     * are not interchangeable overriding declarations. */
    static boolean subsignature(InvocationResolver resolver,InvocationResolver.Target child,InvocationResolver.Target parent){
        if(equivalentSignature(resolver,child,parent))return true;
        if(!child.method.getTypeParameters().isEmpty()||!child.method.getName().equals(parent.method.getName())||child.method.getParameters().size()!=parent.method.getParameters().size())return false;
        Map<String,String> erased=new LinkedHashMap<>(parent.ownerTypes);
        Set<String> pending=new LinkedHashSet<>();for(TypeParameterTree v:parent.method.getTypeParameters()){pending.add(v.getName());erased.remove(v.getName());}
        for(int round=0;!pending.isEmpty()&&round<=parent.method.getTypeParameters().size();round++){
            for(TypeParameterTree v:parent.method.getTypeParameters())if(pending.contains(v.getName())){
                String bound=v.getBounds().isEmpty()?"java.lang.Object":v.getBounds().get(0).toString();
                // For a parameterized first bound only its raw declaration is
                // needed, including self-referential bounds such as Comparable<T>.
                String rawBound=eraseType(bound);
                if(rawBound==null||pending.contains(rawBound))continue;
                String value=resolver.resolveType(parent.type,rawBound,erased);
                if(value==null||!resolver.knownType(parent.type,value))continue;
                erased.put(v.getName(),eraseType(value));pending.remove(v.getName());
            }
        }
        if(!pending.isEmpty())return false;
        for(int i=0;i<child.method.getParameters().size();i++){
            VariableTree a=child.method.getParameters().get(i),b=parent.method.getParameters().get(i);
            if(a.getType()==null||b.getType()==null)return false;
            String left=resolver.resolveType(child.type,a.getType().toString(),child.ownerTypes);
            String right=resolver.resolveType(parent.type,b.getType().toString(),erased);
            right=eraseType(right);
            if(left==null||right==null||resolver.runtimeTypes().sameArgument(child.type.u,left,parent.type.u,right,0)!=RuntimeTypeRelations.Relation.YES)return false;
        }
        return true;
    }
    private static String eraseType(String type){
        if(type==null||type.startsWith("?")||type.startsWith("<"))return null;
        List<String> bounds=intersection(type);if(!bounds.isEmpty())type=bounds.get(0);
        int dimensions=0;while(type.endsWith("[]")){if(++dimensions>32)return null;type=type.substring(0,type.length()-2);}
        StringBuilder result=new StringBuilder(raw(type));while(dimensions-->0)result.append("[]");return result.toString();
    }
    private static boolean sameSymbolic(InvocationResolver resolver,Type a,String x,Map<String,String> ae,Type b,String y,Map<String,String> be){
        String left=resolver.resolveType(a,x,ae),right=resolver.resolveType(b,y,be);
        return symbolicEqual(resolver.runtimeTypes(),a,left,b,right,0);
    }
    private static boolean symbolicEqual(RuntimeTypeRelations relations,Type a,String x,Type b,String y,int depth){
        if(x==null||y==null||depth>32)return false;
        if(x.endsWith("[]")&&y.endsWith("[]"))return symbolicEqual(relations,a,x.substring(0,x.length()-2),b,y.substring(0,y.length()-2),depth+1);
        if(x.startsWith("<method-variable-")||y.startsWith("<method-variable-"))return x.equals(y);
        for(String prefix:Arrays.asList("? extends ","? super "))if(x.startsWith(prefix)||y.startsWith(prefix))return x.startsWith(prefix)&&y.startsWith(prefix)&&symbolicEqual(relations,a,x.substring(prefix.length()),b,y.substring(prefix.length()),depth+1);
        if(x.equals("?")||y.equals("?"))return x.equals(y);
        List<String> xa=DeclaredTypeResolver.typeArguments(x),ya=DeclaredTypeResolver.typeArguments(y);
        if(xa==null||ya==null)return xa==null&&ya==null&&relations.sameArgument(a.u,x,b.u,y,0)==RuntimeTypeRelations.Relation.YES;
        if(xa.size()!=ya.size()||relations.sameArgument(a.u,raw(x),b.u,raw(y),0)!=RuntimeTypeRelations.Relation.YES)return false;
        for(int i=0;i<xa.size();i++)if(!symbolicEqual(relations,a,xa.get(i),b,ya.get(i),depth+1))return false;
        return true;
    }
    static Map<String,String> method(InvocationResolver resolver,RuntimeTypeRelations relations,Type caller,InvocationResolver.Target target,List<String> actual,List<String> explicit){
        return method(resolver,relations,caller,target,actual,explicit,null);
    }
    static Map<String,String> method(InvocationResolver resolver,RuntimeTypeRelations relations,Type caller,InvocationResolver.Target target,List<String> actual,List<String> explicit,String expectedReturn){
        return method(resolver,relations,caller,target,actual,explicit,expectedReturn,null);
    }
    /** Invocation phase determines whether the last formal denotes an array or its element. */
    static Map<String,String> method(InvocationResolver resolver,RuntimeTypeRelations relations,Type caller,InvocationResolver.Target target,List<String> actual,List<String> explicit,String expectedReturn,Boolean expanded){
        Tree declaredReturn=target.method.getReturnType();
        return inferBindings(resolver,relations,caller,target.type,parameterBounds(target.method.getTypeParameters(),Collections.emptyMap()),target.method.getParameters(),
                target.types,actual,explicit,declaredReturn==null?null:declaredReturn.toString(),expectedReturn,expanded);
    }

    static final class DiamondBindings {
        final Map<String,String> owner, operands;
        DiamondBindings(Map<String,String> owner,Map<String,String> operands){this.owner=owner;this.operands=operands;}
    }

    /** 클래스의 타입 인자도 생성자 인자와 선언 경계에서 같은 제약 풀이를 사용한다. */
    static DiamondBindings diamond(InvocationResolver resolver,RuntimeTypeRelations relations,Type caller,Type owner,
            MethodTree constructor,List<VariableTree> formals,List<String> actual,boolean expanded,String expected){
        List<TypeParameterTree> classParameters=owner.c.getTypeParameters();
        List<TypeParameterTree> localParameters=constructor==null?Collections.emptyList():constructor.getTypeParameters();
        Map<String,String> hidden=new LinkedHashMap<>();
        String prefix="$jaaOwner";
        if(!localParameters.isEmpty()){
            String declaration=classParameters.toString()+localParameters+formals;
            while(declaration.contains(prefix))prefix+="$";
        }
        for(TypeParameterTree local:localParameters)for(TypeParameterTree outer:classParameters)
            if(local.getName().equals(outer.getName())){
                // 생성자 내부에서 가려진 클래스 변수는 클래스 제약에서만 임시 이름을 갖는다.
                hidden.put(outer.getName(),prefix+hidden.size());
            }
        Map<String,List<String>> parameters=parameterBounds(classParameters,hidden);
        parameters.putAll(parameterBounds(localParameters,Collections.emptyMap()));
        List<String> returnArguments=new ArrayList<>();
        if(expected!=null)for(TypeParameterTree p:classParameters)returnArguments.add(hidden.getOrDefault(p.getName(),p.getName()));
        String returnType=expected==null?null:owner.fq+"<"+String.join(",",returnArguments)+">";
        Map<String,String> inferred=inferBindings(resolver,relations,caller,owner,parameters,formals,Collections.emptyMap(),
                actual,Collections.emptyList(),returnType,expected,expanded);
        if(inferred==null)return null;
        Map<String,String> ownerTypes=new LinkedHashMap<>();
        for(TypeParameterTree p:classParameters){
            String name=p.getName();
            ownerTypes.put(name,inferred.get(hidden.getOrDefault(name,name)));
        }
        Map<String,String> operandTypes=new LinkedHashMap<>(ownerTypes);
        for(TypeParameterTree p:localParameters)operandTypes.put(p.getName(),inferred.get(p.getName()));
        return new DiamondBindings(ownerTypes,operandTypes);
    }

    private static Map<String,List<String>> parameterBounds(List<TypeParameterTree> declarations,Map<String,String> names){
        Map<String,List<String>> bounds=new LinkedHashMap<>();
        for(TypeParameterTree p:declarations){
            List<String> syntax=new ArrayList<>();
            for(Tree bound:p.getBounds())syntax.add(substitute(bound.toString(),names));
            bounds.put(names.getOrDefault(p.getName(),p.getName()),syntax);
        }
        return bounds;
    }

    private static Map<String,String> inferBindings(InvocationResolver resolver,RuntimeTypeRelations relations,Type caller,Type owner,
            Map<String,List<String>> params,List<VariableTree> formals,Map<String,String> initial,List<String> actual,List<String> explicit,
            String returnSyntax,String expectedReturn,Boolean expanded){
        Map<String,String> result=new LinkedHashMap<>(initial);
        Set<String> variables=params.keySet();
        variables.forEach(result::remove);
        if(!explicit.isEmpty()){
            if(explicit.size()!=params.size())return null;
            int i=0;
            for(String variable:variables)result.put(variable,explicit.get(i++));
        }else{
            Map<String,Constraints> constraints=new LinkedHashMap<>();for(String variable:variables)constraints.put(variable,new Constraints());
            for(int i=0;i<actual.size()&&!formals.isEmpty()&&!variables.isEmpty();i++){
                int index=Math.min(i,formals.size()-1);VariableTree formal=formals.get(index);
                if(formal.getType()==null)return null;
                String pattern=formal.getType().toString(),value=actual.get(i);
                if(formal.isVarArgs()&&pattern.endsWith("[]")&&(expanded!=null?expanded:actual.size()!=formals.size()||value==null||!value.endsWith("[]")))pattern=pattern.substring(0,pattern.length()-2);
                if(!infer(resolver,caller,owner,pattern,value,variables,result,constraints,Constraint.LOWER,0))return null;
            }
            // Assignment contexts contribute upper constraints to a direct T,
            // and invariant argument constraints to an equal generic shape.
            if(expectedReturn!=null&&returnSyntax!=null&&!variables.isEmpty()){
                String projected=returnPattern(resolver,caller,owner,returnSyntax,expectedReturn,variables,result);
                if(projected!=null&&!inferReturn(resolver,caller,owner,projected,expectedReturn,variables,result,constraints,Constraint.UPPER,0))return null;
            }
            // Propagate concrete lower constraints through dependent bounds before
            // choosing any default. For <T extends U,U>, a String argument for T
            // constrains U even when U has no direct argument. Nested bounds use
            // the same invariant/wildcard inference as ordinary arguments.
            int rounds=Math.max(1,params.size()*2+1);
            boolean changed;
            do {
                int before=constraintCount(constraints);
                for(Map.Entry<String,List<String>> parameter:params.entrySet()){
                    Constraints limits=constraints.get(parameter.getKey());
                    Set<String> inputs=new LinkedHashSet<>(limits.lower);inputs.addAll(limits.exact);
                    for(String bound:parameter.getValue())for(String input:inputs){
                        if(!infer(resolver,caller,owner,bound,input,variables,result,constraints,Constraint.LOWER,0))return null;
                    }
                }
                changed=constraintCount(constraints)!=before;
                if(changed&&--rounds==0)return null;
            }while(changed);
            // Resolve dependent upper bounds against a provisional environment.
            // Recompute each variable's candidate constraints on every round;
            // never retain an upper bound from a superseded substitution.
            Map<String,String> resolved=new LinkedHashMap<>(result);
            rounds=Math.max(2,params.size()*3+2);
            boolean stable=false;
            while(rounds-->0){
                Map<String,String> next=new LinkedHashMap<>(result);
                for(Map.Entry<String,List<String>> parameter:params.entrySet()){
                    Constraints limits=new Constraints(constraints.get(parameter.getKey()));
                    boolean pending=false;
                    for(String syntax:parameter.getValue()){
                        if(unbound(syntax,variables,resolved)){pending=true;continue;}
                        String upper=resolver.resolveType(owner,syntax,resolved);
                        if(upper==null||!relations.known(caller.u,upper)){pending=true;continue;}
                        limits.add(Constraint.UPPER,upper);
                    }
                    if(parameter.getValue().isEmpty())limits.add(Constraint.UPPER,"java.lang.Object");
                    String value=solve(relations,caller,limits);
                    if(value!=null)next.put(parameter.getKey(),value);
                    else if(!pending)return null;
                }
                if(next.equals(resolved)){stable=true;break;}
                resolved=next;
            }
            if(!stable)return null;
            result=resolved;
        }
        for(Map.Entry<String,List<String>> p:params.entrySet()){
            String value=result.get(p.getKey());if(value==null||value.startsWith("<")||value.startsWith("?")||RuntimeTypeRelations.primitive(value)||!relations.known(caller.u,value))return null;
            for(String bound:p.getValue()){
                String expected=resolver.resolveType(owner,bound,result);
                if(expected==null||relations.assignable(owner.u,expected,caller.u,value)!=RuntimeTypeRelations.Relation.YES)return null;
            }
        }
        return Collections.unmodifiableMap(result);
    }
    private static int constraintCount(Map<String,Constraints> constraints){
        int count=0;for(Constraints c:constraints.values())count+=c.lower.size()+c.exact.size()+c.upper.size();return count;
    }
    private static boolean unbound(String syntax,Set<String> variables,Map<String,String> bindings){
        java.util.regex.Matcher names=java.util.regex.Pattern.compile("[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*").matcher(syntax);
        while(names.find())if(variables.contains(names.group())&&!bindings.containsKey(names.group()))return true;
        return false;
    }
    private enum Constraint { LOWER, EXACT, UPPER }
    private static final class Constraints {
        final Set<String> lower=new LinkedHashSet<>(),exact=new LinkedHashSet<>(),upper=new LinkedHashSet<>();
        Constraints(){}
        Constraints(Constraints source){lower.addAll(source.lower);exact.addAll(source.exact);upper.addAll(source.upper);}
        void add(Constraint kind,String value){(kind==Constraint.LOWER?lower:kind==Constraint.UPPER?upper:exact).add(value);}
    }
    /** Select a proven common bound. An intersection or an ambiguous least
     * upper bound is deliberately not fabricated from a single input. */
    private static String solve(RuntimeTypeRelations relations,Type caller,Constraints constraints){
        Set<String> candidates=new LinkedHashSet<>();
        if(!constraints.exact.isEmpty()){
            if(constraints.exact.size()!=1)return null;candidates.addAll(constraints.exact);
        }else if(!constraints.lower.isEmpty()){
            for(String value:constraints.lower)candidates.addAll(relations.inferenceSupertypes(caller.u,value));
        }else if(!constraints.upper.isEmpty())candidates.addAll(constraints.upper);
        else return null; // no input or target constraint
        List<String> applicable=new ArrayList<>();
        for(String candidate:candidates){
            if(constraints.lower.stream().allMatch(v->relations.assignable(caller.u,candidate,caller.u,v)==RuntimeTypeRelations.Relation.YES)
                    &&constraints.upper.stream().allMatch(v->relations.assignable(caller.u,v,caller.u,candidate)==RuntimeTypeRelations.Relation.YES))applicable.add(candidate);
        }
        String selected=null;
        for(String candidate:applicable){
            boolean dominates=applicable.stream().allMatch(v->relations.assignable(caller.u,v,caller.u,candidate)==RuntimeTypeRelations.Relation.YES);
            if(dominates){if(selected!=null&&!selected.equals(candidate))return null;selected=candidate;}
        }
        if(selected!=null)return selected;
        // The least upper bound can be an intersection of incomparable
        // interfaces. Keep every minimal proven bound rather than selecting
        // one arbitrarily. Actual lower operands witness compatibility.
        if(constraints.lower.isEmpty()||!constraints.exact.isEmpty())return null;
        List<String> common=new ArrayList<>();for(String candidate:candidates)if(!RuntimeTypeRelations.primitive(candidate)&&constraints.lower.stream().allMatch(v->relations.assignable(caller.u,candidate,caller.u,v)==RuntimeTypeRelations.Relation.YES))common.add(candidate);
        if(common.size()<2)return null;
        List<String> minimal=new ArrayList<>();
        for(String candidate:common){boolean dominated=false;for(String other:common)if(!candidate.equals(other)&&relations.assignable(caller.u,candidate,caller.u,other)==RuntimeTypeRelations.Relation.YES&&relations.assignable(caller.u,other,caller.u,candidate)==RuntimeTypeRelations.Relation.NO){dominated=true;break;}if(!dominated)minimal.add(candidate);}
        if(minimal.size()<2||minimal.size()>8)return null;
        Set<String> bounds=new TreeSet<>();for(String value:minimal){List<String> nested=intersection(value);if(nested.isEmpty())bounds.add(value);else bounds.addAll(nested);}
        if(bounds.size()<2||bounds.size()>8)return null;
        String combined=String.join(" & ",bounds);
        return relations.known(caller.u,combined)&&constraints.lower.stream().allMatch(v->relations.assignable(caller.u,combined,caller.u,v)==RuntimeTypeRelations.Relation.YES)&&constraints.upper.stream().allMatch(v->relations.assignable(caller.u,v,caller.u,combined)==RuntimeTypeRelations.Relation.YES)?combined:null;
    }
    /** Project a symbolic return shape onto the expected generic declaration.
     * This is the reverse direction of argument inference: ArrayList<T> in a
     * List<String> context constrains T even without any input operands. */
    private static String returnPattern(InvocationResolver resolver,Type caller,Type owner,String pattern,String expected,Set<String> variables,Map<String,String> bindings){
        if(variables.contains(pattern)||pattern.endsWith("[]")&&expected.endsWith("[]"))return pattern;
        if(DeclaredTypeResolver.typeArguments(expected)==null)return null;
        String from=resolver.resolveType(owner,raw(pattern),bindings),to=resolver.resolveType(caller,raw(expected),Collections.emptyMap());
        if(from==null||to==null)return null;
        Map<String,String> symbolic=new LinkedHashMap<>(bindings);for(String v:variables)symbolic.put(v,v);
        String use=resolver.resolveType(owner,pattern,symbolic);if(use==null)return null;
        if(from.equals(to))return use;
        Type source=resolver.uniqueType(owner,from),destination=resolver.uniqueType(caller,to);
        return source!=null&&destination!=null?project(resolver,source,use,destination):resolver.runtimeTypes().projectStandard(caller.u,to,owner.u,use);
    }
    /** Wildcard target arguments impose upper/lower constraints, not an exact
     * equality to a wildcard token. Invariant nested arguments remain exact. */
    private static boolean inferReturn(InvocationResolver resolver,Type caller,Type owner,String pattern,String expected,Set<String> variables,Map<String,String> bindings,Map<String,Constraints> constraints,Constraint kind,int depth){
        if(depth>24)return false;
        pattern=pattern.trim();expected=expected.trim();
        if(expected.equals("?"))return true;
        if(expected.startsWith("? extends "))return inferReturn(resolver,caller,owner,pattern,expected.substring(10),variables,bindings,constraints,Constraint.UPPER,depth+1);
        if(expected.startsWith("? super "))return inferReturn(resolver,caller,owner,pattern,expected.substring(8),variables,bindings,constraints,Constraint.LOWER,depth+1);
        if(pattern.startsWith("?"))return true; // do not manufacture a capture; final assignment must prove compatibility
        if(variables.contains(pattern))return infer(resolver,caller,owner,pattern,expected,variables,bindings,constraints,kind,depth+1);
        if(pattern.endsWith("[]")&&expected.endsWith("[]"))return inferReturn(resolver,caller,owner,pattern.substring(0,pattern.length()-2),expected.substring(0,expected.length()-2),variables,bindings,constraints,kind,depth+1);
        List<String> p=DeclaredTypeResolver.typeArguments(pattern),e=DeclaredTypeResolver.typeArguments(expected);
        if(p==null||e==null||p.size()!=e.size()||!Objects.equals(resolver.resolveType(owner,raw(pattern),bindings),resolver.resolveType(caller,raw(expected),Collections.emptyMap())))return true;
        for(int i=0;i<p.size();i++)if(!inferReturn(resolver,caller,owner,p.get(i),e.get(i),variables,bindings,constraints,Constraint.EXACT,depth+1))return false;
        return true;
    }
    private static boolean infer(InvocationResolver resolver,Type caller,Type owner,String pattern,String actual,Set<String> variables,Map<String,String> ownerBindings,Map<String,Constraints> constraints,Constraint kind,int depth){
        if(depth>24)return false;
        if(actual==null||InvocationApplicability.NULL_TYPE.equals(actual)||actual.isEmpty())return true;
        pattern=pattern.trim();actual=actual.trim();
        if(pattern.equals("?"))return true;
        if(pattern.startsWith("? extends ")){
            if(actual.equals("?")||actual.startsWith("? super "))return false;
            return infer(resolver,caller,owner,pattern.substring(10),actual.startsWith("? extends ")?actual.substring(10):actual,variables,ownerBindings,constraints,Constraint.LOWER,depth+1);
        }
        if(pattern.startsWith("? super ")){
            if(actual.equals("?")||actual.startsWith("? extends "))return false;
            return infer(resolver,caller,owner,pattern.substring(8),actual.startsWith("? super ")?actual.substring(8):actual,variables,ownerBindings,constraints,Constraint.UPPER,depth+1);
        }
        if(variables.contains(pattern)){
            if(actual.startsWith("?"))return false;
            String value=RuntimeTypeRelations.primitive(actual)?ScalarConversion.wrapper(actual):resolver.resolveType(caller,actual,Collections.emptyMap());
            if(value==null)return false;constraints.get(pattern).add(kind,value);return true;
        }
        if(pattern.endsWith("[]")&&actual.endsWith("[]"))return infer(resolver,caller,owner,pattern.substring(0,pattern.length()-2),actual.substring(0,actual.length()-2),variables,ownerBindings,constraints,kind,depth+1);
        List<String> p=DeclaredTypeResolver.typeArguments(pattern),a=DeclaredTypeResolver.typeArguments(actual);
        if(p==null)return true;
        String expected=resolver.resolveType(owner,raw(pattern),ownerBindings),observed=resolver.resolveType(caller,raw(actual),Collections.emptyMap());
        if(!Objects.equals(expected,observed)){
            Type from=resolver.uniqueType(caller,observed),to=resolver.uniqueType(owner,expected);
            String projected=from!=null&&to!=null?project(resolver,from,actual,to):resolver.runtimeTypes().projectStandard(owner.u,expected,caller.u,actual);if(projected==null)return true;a=DeclaredTypeResolver.typeArguments(projected);
        }
        if(a==null||p.size()!=a.size())return true;
        for(int i=0;i<p.size();i++)if(!infer(resolver,caller,owner,p.get(i),a.get(i),variables,ownerBindings,constraints,Constraint.EXACT,depth+1))return false;
        return true;
    }
}
