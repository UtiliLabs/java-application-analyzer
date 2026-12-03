package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.VariableTree;
import java.util.*;

/** Invocation applicability in strict, loose and variable arity phases. Strict conversion precedes boxing /
 * unboxing. Most specific is based on resolved declaration types, not scores
 * or method names. Unknown applicability never wins an overload tie. */
final class InvocationApplicability {
    static final String NULL_TYPE="<null-literal>";
    private final RuntimeTypeRelations types;
    private final InvocationResolver resolver;
    InvocationApplicability(RuntimeTypeRelations types,InvocationResolver resolver){this.types=Objects.requireNonNull(types);this.resolver=Objects.requireNonNull(resolver);}
    private static final class Candidate {
        final InvocationResolver.Target target;final Type owner;final List<String> formals;final boolean variable;
        Candidate(Type owner,InvocationResolver.Target target,List<String> formals,boolean variable){this.owner=owner;this.target=target;this.formals=formals;this.variable=variable;}
    }
    private Candidate candidate(InvocationResolver.Target target){
        if(target.unresolved)return null;
        if(!target.method.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC))for(io.javaapplicationanalyzer.analysis.syntax.Syntax.TypeParameterTree p:target.type.c.getTypeParameters())if(!target.ownerTypes.containsKey(p.getName()))return null;
        for(io.javaapplicationanalyzer.analysis.syntax.Syntax.TypeParameterTree p:target.method.getTypeParameters())if(!target.types.containsKey(p.getName()))return null;
        List<String> formals=new ArrayList<>();
        for(VariableTree formal:target.method.getParameters()){
            if(formal.getType()==null)return null;
            String syntax=formal.getType().toString();String type=resolver.resolveType(target.type,syntax,target.types);if(type==null)return null;
            formals.add(type);
        }
        return new Candidate(target.type,target,formals,!target.method.getParameters().isEmpty()&&target.method.getParameters().get(target.method.getParameters().size()-1).isVarArgs());
    }
    private RuntimeTypeRelations.Relation strict(Unit from,String actual,Unit to,String formal){
        if(actual==null||formal==null||formal.startsWith("<"))return RuntimeTypeRelations.Relation.UNKNOWN;
        if(NULL_TYPE.equals(actual))return RuntimeTypeRelations.primitive(formal)?RuntimeTypeRelations.Relation.NO:RuntimeTypeRelations.Relation.YES;
        boolean a=RuntimeTypeRelations.primitive(actual),f=RuntimeTypeRelations.primitive(formal);
        if(a||f)return a&&f&&ScalarConversion.widening(actual,formal)?RuntimeTypeRelations.Relation.YES:RuntimeTypeRelations.Relation.NO;
        return types.assignable(to,formal,from,actual);
    }
    RuntimeTypeRelations.Relation conversion(Unit from,String actual,Unit to,String formal,boolean loose){
        RuntimeTypeRelations.Relation strict=strict(from,actual,to,formal);
        if(strict!=RuntimeTypeRelations.Relation.NO||!loose||actual==null||NULL_TYPE.equals(actual))return strict;
        if(RuntimeTypeRelations.primitive(actual)&&!RuntimeTypeRelations.primitive(formal)){
            String boxed=ScalarConversion.wrapper(actual);return boxed==null?RuntimeTypeRelations.Relation.NO:types.assignable(to,formal,from,boxed);
        }
        if(RuntimeTypeRelations.primitive(formal)&&!RuntimeTypeRelations.primitive(actual)){
            String canonical=types.scalarDeclaration(from,actual),unboxed=ScalarConversion.primitive(canonical);
            if(unboxed==null)return types.known(from,actual)?RuntimeTypeRelations.Relation.NO:RuntimeTypeRelations.Relation.UNKNOWN;
            return ScalarConversion.widening(unboxed,formal)?RuntimeTypeRelations.Relation.YES:RuntimeTypeRelations.Relation.NO;
        }
        return RuntimeTypeRelations.Relation.NO;
    }
    Binding implicitBindingForPhase(List<String> formals,boolean variable,int arity,int phase){
        return binding(new Candidate(null,null,formals,variable),arity,phase==2);
    }
    static final class Binding {
        final List<String> operandTypes; final String packedArray;
        Binding(List<String> types,String packedArray){this.operandTypes=Collections.unmodifiableList(new ArrayList<>(types));this.packedArray=packedArray;}
        boolean expanded(){return packedArray!=null;}
        /** Pack evaluated operands exactly once; fixed-array arguments preserve
         * their original identity, including an explicitly supplied null. */
        <V> List<EvaluatedValue<V>> bind(List<EvaluatedValue<V>> values,int formalCount,java.util.function.BiFunction<String,List<EvaluatedValue<V>>,EvaluatedValue<V>> allocate){
            if(values.size()!=operandTypes.size())return null;
            if(!expanded())return values.size()==formalCount?values:null;
            int prefix=formalCount-1;
            if(prefix<0||prefix>values.size())return null;
            EvaluatedValue<V> array=allocate.apply(packedArray,values.subList(prefix,values.size()));
            if(array==null||array.origin==null)return null;
            List<EvaluatedValue<V>> result=new ArrayList<>(values.subList(0,prefix));result.add(array);
            return Collections.unmodifiableList(result);
        }
    }
    Binding bindingForPhase(InvocationResolver.Target target,int arity,int phase){return binding(candidate(target),arity,phase==2);}
    /** 선언 상한에도 들어갈 수 없는 독립 인자는 어떤 추론으로도 이 후보에 적용될 수 없다. */
    boolean violatesDeclaredBound(Type caller,InvocationResolver.Target target,List<String> independent,int phase){
        Map<String,String> variables=resolver.declarationVariables(target.type,target.method);
        Candidate declaration=candidate(new InvocationResolver.Target(target.type,target.method,variables));
        return violatesBound(caller,declaration,independent,phase==2,phase!=0);
    }
    private boolean violatesBound(Type caller,Candidate declaration,List<String> independent,boolean expanded,boolean loose){
        Binding shape=binding(declaration,independent.size(),expanded);
        if(shape==null)return false;
        for(int i=0;i<independent.size();i++){
            String actual=independent.get(i);
            if(actual==null)continue;
            String formal=shape.operandTypes.get(i);
            CaptureTypes.Bounds bound=resolver.captureBounds(formal);
            Unit scope=bound==null?declaration.owner.u:bound.scope;
            if(bound!=null)formal=bound.upper;
            if(formal.indexOf('#')>=0)continue;
            if(conversion(caller.u,actual,scope,formal,loose)==RuntimeTypeRelations.Relation.NO)return true;
        }
        return false;
    }
    private Binding binding(Candidate c,int arity,boolean expand){
        if(c==null)return null;
        int size=c.formals.size();
        if(!expand)return size==arity?new Binding(c.formals,null):null;
        if(!c.variable||arity<size-1)return null;
        String array=c.formals.get(size-1);if(!array.endsWith("[]"))return null;
        List<String> types=new ArrayList<>(c.formals.subList(0,size-1));
        while(types.size()<arity)types.add(array.substring(0,array.length()-2));
        return new Binding(types,array);
    }
    private RuntimeTypeRelations.Relation applicable(Type caller,List<String> arguments,Candidate c,int phase){
        if(c==null)return RuntimeTypeRelations.Relation.UNKNOWN;
        if(c.target!=null&&c.target.phase>=0&&c.target.phase!=phase)return RuntimeTypeRelations.Relation.NO;
        if(c.target!=null&&c.target.invocationTypes!=null)arguments=c.target.invocationTypes;
        Binding b=binding(c,arguments.size(),phase==2);if(b==null)return RuntimeTypeRelations.Relation.NO;
        return applicable(caller,c.owner,arguments,b,phase);
    }
    RuntimeTypeRelations.Relation applicable(Type caller,Type owner,List<String> arguments,Binding shape,int phase){
        boolean unknown=false;
        for(int i=0;i<arguments.size();i++){
            RuntimeTypeRelations.Relation relation=conversion(caller.u,arguments.get(i),owner.u,shape.operandTypes.get(i),phase!=0);
            if(relation==RuntimeTypeRelations.Relation.NO)return relation;
            unknown|=relation==RuntimeTypeRelations.Relation.UNKNOWN;
        }
        return unknown?RuntimeTypeRelations.Relation.UNKNOWN:RuntimeTypeRelations.Relation.YES;
    }
    private String specificFormal(Candidate c,int i,boolean expanded){
        int n=c.formals.size();if(!expanded||i<n-1)return c.formals.get(i);
        String array=c.formals.get(n-1);return array.substring(0,array.length()-2);
    }
    private boolean moreSpecific(Candidate a,Candidate b,int arity,boolean expanded){
        boolean narrower=false;
        int count=expanded?Math.max(arity,Math.max(a.formals.size(),b.formals.size())):arity;
        for(int i=0;i<count;i++){
            String left=specificFormal(a,i,expanded),right=specificFormal(b,i,expanded);
            if(strict(a.owner.u,left,b.owner.u,right)!=RuntimeTypeRelations.Relation.YES)return false;
            narrower|=strict(b.owner.u,right,a.owner.u,left)==RuntimeTypeRelations.Relation.NO;
        }
        return narrower;
    }
    /** 다른 선언의 타입 변수로부터 비교 대상의 변수를 추론한다(JLS 18.5.4).
     * 실제 호출 인자로 고정된 변수는 선언 간 특이성 비교에 사용하지 않는다. */
    private RuntimeTypeRelations.Relation diamondSpecificity(Candidate from,Candidate to,int arity,boolean expanded){
        int count=expanded?Math.max(arity,Math.max(from.formals.size(),to.formals.size())):arity;
        List<String> fromFormals=new ArrayList<>(count);
        for(int i=0;i<count;i++)fromFormals.add(specificFormal(from,i,expanded));
        if(violatesBound(from.owner,to,fromFormals,expanded,false))return RuntimeTypeRelations.Relation.NO;
        TypeEnvironment.DiamondBindings inferred=TypeEnvironment.diamond(resolver,types,from.owner,to.owner,to.target.method,
                to.target.method.getParameters(),fromFormals,expanded,null);
        if(inferred==null)return RuntimeTypeRelations.Relation.UNKNOWN;
        Candidate adapted=candidate(new InvocationResolver.Target(to.owner,to.target.method,inferred.operands,inferred.owner,false));
        if(adapted==null)return RuntimeTypeRelations.Relation.UNKNOWN;
        boolean unknown=false;
        for(int i=0;i<count;i++){
            RuntimeTypeRelations.Relation relation=strict(from.owner.u,fromFormals.get(i),to.owner.u,specificFormal(adapted,i,expanded));
            if(relation==RuntimeTypeRelations.Relation.NO)return relation;
            unknown|=relation==RuntimeTypeRelations.Relation.UNKNOWN;
        }
        return unknown?RuntimeTypeRelations.Relation.UNKNOWN:RuntimeTypeRelations.Relation.YES;
    }
    InvocationResolver.Target resolve(Type caller,List<InvocationResolver.Target> choices,List<String> arguments){return resolve(caller,choices,arguments,true);}
    InvocationResolver.Target resolve(Type caller,List<InvocationResolver.Target> choices,List<String> arguments,boolean allowUnprovenSole){
        if(choices.isEmpty())return null;
        for(int phase=0;phase<3;phase++){
            PhaseResult result=resolvePhase(caller,choices,arguments,phase,allowUnprovenSole);
            if(result.terminal)return result.target;
        }
        return null;
    }
    static final class PhaseResult {
        final boolean terminal; final InvocationResolver.Target target;
        PhaseResult(boolean terminal,InvocationResolver.Target target){this.terminal=terminal;this.target=target;}
    }
    /** A failure to prove an applicable candidate is distinct from a proven empty phase. */
    PhaseResult resolvePhase(Type caller,List<InvocationResolver.Target> choices,List<String> arguments,int phase,boolean allowUnprovenSole){
        return resolvePhase(caller,choices,arguments,phase,allowUnprovenSole,false);
    }
    PhaseResult resolvePhase(Type caller,List<InvocationResolver.Target> choices,List<String> arguments,int phase,
            boolean allowUnprovenSole,boolean diamond){
        List<Candidate> applicable=new ArrayList<>();boolean unknown=false;
        for(InvocationResolver.Target target:choices){
            Candidate c=candidate(target);RuntimeTypeRelations.Relation relation=applicable(caller,arguments,c,phase);
            if(relation==RuntimeTypeRelations.Relation.YES)applicable.add(c);else if(relation==RuntimeTypeRelations.Relation.UNKNOWN)unknown=true;
        }
        if(unknown){
            if(allowUnprovenSole&&choices.size()==1&&!choices.get(0).unresolved&&choices.get(0).type.c.getTypeParameters().isEmpty()&&choices.get(0).method.getTypeParameters().isEmpty()&&!choices.get(0).method.getParameters().stream().anyMatch(VariableTree::isVarArgs))return new PhaseResult(true,choices.get(0));
            return new PhaseResult(true,null);
        }
        if(applicable.isEmpty())return new PhaseResult(false,null);
        if(applicable.size()==1)return new PhaseResult(true,selected(applicable.get(0),arguments.size(),phase));
        // 다이아몬드 후보의 인자별 추론 결과를 선언 자체가 더 구체적이라는 근거로 쓰지 않는다.
        Map<Candidate,Candidate> declarations=new IdentityHashMap<>();
        if(diamond)for(Candidate item:applicable){
            Map<String,String> variables=resolver.declarationVariables(item.owner,item.target.method);
            Candidate declaration=candidate(new InvocationResolver.Target(item.owner,item.target.method,variables));
            if(declaration==null)return new PhaseResult(true,null);
            declarations.put(item,declaration);
        }
        Candidate winner=null;
        for(Candidate a:applicable){
            boolean dominates=true;
            for(Candidate b:applicable)if(a!=b){
                int arity=arguments.size();
                boolean expanded=phase==2;
                Candidate left=declarations.getOrDefault(a,a),right=declarations.getOrDefault(b,b);
                boolean narrower=diamond
                        ?diamondSpecificity(left,right,arity,expanded)==RuntimeTypeRelations.Relation.YES
                            &&diamondSpecificity(right,left,arity,expanded)==RuntimeTypeRelations.Relation.NO
                        :moreSpecific(left,right,arity,expanded);
                if(!narrower){dominates=false;break;}
            }
            if(dominates){if(winner!=null)return new PhaseResult(true,null);winner=a;}
        }
        return new PhaseResult(true,winner==null?null:selected(winner,arguments.size(),phase));
    }

    private InvocationResolver.Target selected(Candidate candidate,int arity,int phase){
        return candidate.target.selected(phase,binding(candidate,arity,phase==2));
    }

}
