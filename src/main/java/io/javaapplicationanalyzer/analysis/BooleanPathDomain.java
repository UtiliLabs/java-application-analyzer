package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.ExpressionTree;
import java.util.*;

/** Immutable set of feasible assignments. Path and local formula queries
 * share the same bit-mask interpreter. */
final class BooleanPathDomain {
    private final List<String> names;
    private final long feasible;
    private BooleanPathDomain(List<String> names,long feasible){this.names=names;this.feasible=feasible;}
    static BooleanPathDomain create(Set<String> stable,Map<String,Boolean> known){
        if(stable.size()>BooleanSemantics.MAX_VARIABLES)return null;
        List<String> names=Collections.unmodifiableList(new ArrayList<>(new TreeSet<>(stable)));
        long bits=BooleanSemantics.universe(names.size());
        for(int i=0;i<names.size();i++){
            Boolean value=known.get(names.get(i));if(value!=null){long mask=BooleanSemantics.variableMask(i);bits&=value?mask:~mask;}
        }
        return new BooleanPathDomain(names,bits);
    }
    Boolean value(ExpressionTree expression){
        if(empty())return null;Long mask=BooleanSemantics.mask(expression,names,0);if(mask==null)return null;
        long yes=feasible&mask;return yes==0?Boolean.FALSE:yes==feasible?Boolean.TRUE:null;
    }
    BooleanPathDomain restrict(ExpressionTree expression,boolean truth){
        Long mask=BooleanSemantics.mask(expression,names,0);return mask==null?this:withMask(truth?mask:~mask);
    }
    Boolean value(ExpressionTree expression,java.util.function.Function<ExpressionTree,Boolean> leaf){
        if(empty())return null;
        BooleanSemantics.TruthMask mask=BooleanSemantics.partialMask(expression,names,leaf,0);
        return (feasible&mask.yes)==feasible?Boolean.TRUE:(feasible&mask.no)==feasible?Boolean.FALSE:null;
    }
    BooleanPathDomain restrict(ExpressionTree expression,boolean truth,java.util.function.Function<ExpressionTree,Boolean> leaf){
        BooleanSemantics.TruthMask mask=BooleanSemantics.partialMask(expression,names,leaf,0);
        return withMask(~(truth?mask.no:mask.yes));
    }
    BooleanPathDomain restrict(String name,boolean truth){
        int bit=names.indexOf(name);if(bit<0)return this;long mask=BooleanSemantics.variableMask(bit);return withMask(truth?mask:~mask);
    }
    private BooleanPathDomain withMask(long mask){long next=feasible&mask;return next==feasible?this:new BooleanPathDomain(names,next);}
    boolean empty(){return feasible==0;}
    boolean tracks(String name){return names.contains(name);}
    /** Export only restrictions beyond the known entry constants. Each bit is a
     * feasible assignment, not an independent flag approximation. */
    Relation exitRelation(List<? extends io.javaapplicationanalyzer.analysis.syntax.Syntax.VariableTree> parameters,Map<String,Boolean> entry){
        long initial=BooleanSemantics.universe(names.size());
        for(int i=0;i<names.size();i++){Boolean fixed=entry.get(names.get(i));if(fixed!=null){long mask=BooleanSemantics.variableMask(i);initial&=fixed?mask:~mask;}}
        if(feasible==initial)return null;
        int[] positions=new int[names.size()];Arrays.fill(positions,-1);
        long allowed=feasible;
        for(int i=0;i<names.size();i++){
            long mask=BooleanSemantics.variableMask(i);int shift=1<<i;
            if(entry.containsKey(names.get(i))){allowed|=((allowed&mask)>>>shift)|((allowed&~mask)<<shift);continue;}
            for(int j=0;j<parameters.size();j++)if(names.get(i).equals(parameters.get(j).getName())){positions[i]=j;break;}
        }
        return new Relation(positions,allowed);
    }
    static final class Relation {
        private final int[] positions;private final long allowed;
        Relation(int[] positions,long allowed){this.positions=positions.clone();this.allowed=allowed;}
        @Override public boolean equals(Object other){return other instanceof Relation&&allowed==((Relation)other).allowed&&Arrays.equals(positions,((Relation)other).positions);}
        @Override public int hashCode(){return 31*Arrays.hashCode(positions)+Long.hashCode(allowed);}
        /** Substitute the already evaluated stable actual bindings into the
         * caller's finite domain. Unknown substitution must not become proof. */
        boolean project(FlowPath<?> caller,List<? extends ExpressionTree> actual,boolean[] stable){
            BooleanPathDomain domain=caller.domain;
            if(domain==null)domain=create(Collections.emptySet(),Collections.emptyMap());
            long[] values=new long[positions.length];
            for(int i=0;i<positions.length;i++){
                int shift=1<<i;long mask=BooleanSemantics.variableMask(i);
                // An irrelevant dimension needs no actual argument mapping.
                if(((allowed&mask)>>>shift)==(allowed&~mask))continue;
                int position=positions[i];if(position<0||position>=actual.size()||!stable[position])return false;
                ExpressionTree expression=actual.get(position);
                Long bits=BooleanSemantics.mask(expression,domain.names,0);
                if(bits==null){Boolean known=BooleanSemantics.booleanValue(expression,caller.booleans,0);if(known==null)return false;bits=known?-1L:0L;}
                values[i]=bits;
            }
            long keep=0;
            for(int assignment=0;assignment<(1<<domain.names.size());assignment++){
                long bit=1L<<assignment;if((domain.feasible&bit)==0)continue;
                int formal=0;for(int i=0;i<values.length;i++)if((values[i]&bit)!=0)formal|=1<<i;
                if((allowed&(1L<<formal))!=0)keep|=bit;
            }
            caller.domain=domain.withMask(keep);caller.domain.commonInto(caller.booleans);return true;
        }
    }
    @Override public boolean equals(Object other){return other instanceof BooleanPathDomain&&feasible==((BooleanPathDomain)other).feasible&&names.equals(((BooleanPathDomain)other).names);}
    @Override public int hashCode(){return Objects.hash(names,feasible);}
    void commonInto(Map<String,Boolean> out){
        if(empty())return;
        for(int i=0;i<names.size();i++){long yes=feasible&BooleanSemantics.variableMask(i);if(yes==0)out.put(names.get(i),false);else if(yes==feasible)out.put(names.get(i),true);}
    }
}
