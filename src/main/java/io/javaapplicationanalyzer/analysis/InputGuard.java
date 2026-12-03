package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Proven exit restrictions on unchanged formal bindings, indexed by parameter
 * position rather than callee-local name. Unsupported correlations cannot be
 * exported as a proof. No literal text or business model is retained. */
final class InputGuard {
    static final InputGuard EMPTY=new InputGuard(true,Collections.emptyMap());
    final boolean complete;
    private final Map<Integer,ValueFacts> restrictions;
    private final BooleanPathDomain.Relation relation;
    private final Map<Integer,Object> runtimeTypes;
    private InputGuard(boolean complete,Map<Integer,ValueFacts> restrictions){this(complete,restrictions,null,Collections.emptyMap());}
    private InputGuard(boolean complete,Map<Integer,ValueFacts> restrictions,BooleanPathDomain.Relation relation,Map<Integer,Object> runtimeTypes){
        this.complete=complete;this.restrictions=Collections.unmodifiableMap(new LinkedHashMap<>(restrictions));this.relation=relation;this.runtimeTypes=Collections.unmodifiableMap(new LinkedHashMap<>(runtimeTypes));
    }
    boolean sameRestrictions(InputGuard other){return other!=null&&complete==other.complete&&restrictions.equals(other.restrictions)&&Objects.equals(relation,other.relation)&&runtimeTypes.equals(other.runtimeTypes);}
    static InputGuard capture(List<? extends VariableTree> parameters,FlowPath<?> path,CallInputFacts initial){
        if(path.guardUnproven)return new InputGuard(false,Collections.emptyMap());
        Map<Integer,ValueFacts> facts=new LinkedHashMap<>();Map<Integer,Object> runtimeTypes=new LinkedHashMap<>();
        for(int i=0;i<parameters.size();i++){
            String name=parameters.get(i).getName();
            if(!path.stableInputs.contains(name))continue;
            Object runtime=path.runtimeTypes.get(name);if(runtime!=null&&runtime!=initial.runtimeTypes.get(name))runtimeTypes.put(i,runtime);
            Boolean flag=path.booleans.get(name);IntegralRange number=path.numbers.get(name);ReferenceValue reference=path.referenceFacts.get(name);
            if(Objects.equals(flag,initial.flags.get(name))||path.domain!=null&&path.domain.tracks(name))flag=null;
            if(Objects.equals(number,initial.numbers.get(name)))number=null;
            if(!ReferenceValue.knownNullness(reference)||reference==initial.references.get(name))reference=null;
            if(flag!=null||number!=null||reference!=null)facts.put(i,new ValueFacts(false,number,reference,flag));
        }
        BooleanPathDomain.Relation relation=path.domain==null?null:path.domain.exitRelation(parameters,initial.flags);
        return facts.isEmpty()&&relation==null&&runtimeTypes.isEmpty()?EMPTY:new InputGuard(true,facts,relation,runtimeTypes);
    }
    /** Apply at the already evaluated invocation boundary. Later arguments must
     * not have invalidated the earlier actual binding. A contradictory branch
     * is infeasible; an unsupported mapping is not a proof. */
    boolean project(FlowPath<?> caller,List<? extends ExpressionTree> arguments,boolean[] stableSuffix){
        if(!complete)return false;
        if(relation!=null&&!relation.project(caller,arguments,stableSuffix))return false;
        if(!caller.feasible())return true;
        for(Map.Entry<Integer,Object> runtime:runtimeTypes.entrySet()){
            int i=runtime.getKey();if(i>=arguments.size()||!stableSuffix[i])return false;
            String name=RuntimeReceiverGuard.stableBinding(caller,arguments.get(i));
            if(name==null||!new RuntimeReceiverGuard(name,runtime.getValue()).apply(caller))return false;
            if(!caller.feasible())return true;
        }
        for(Map.Entry<Integer,ValueFacts> restriction:restrictions.entrySet()){
            int index=restriction.getKey();if(index>=arguments.size()||!stableSuffix[index])return false;
            ExpressionTree actual=PathValueSemantics.unwrap(arguments.get(index));ValueFacts fact=restriction.getValue();
            if(actual instanceof LiteralTree){
                ValueFacts literal=ValueFacts.syntax(actual,IntegralRange.intConstant(actual));
                if(fact.integer!=null){if(literal.integer==null)return false;if(fact.integer.intersect(literal.integer)==null)caller.impossible=true;}
                if(fact.flag!=null){if(literal.flag==null)return false;if(!fact.flag.equals(literal.flag))caller.impossible=true;}
                if(fact.reference!=null){if(literal.reference==null)return false;if(fact.reference.nullness!=literal.reference.nullness)caller.impossible=true;}
                continue;
            }
            if(fact.flag!=null){
                BooleanSemantics.FlagRef ref=BooleanSemantics.flagRef(actual);
                if(ref==null||!caller.locals.contains(ref.name)||!"boolean".equals(caller.receivers.get(ref.name)))return false;
                boolean required=fact.flag^ref.inverted;Boolean prior=caller.booleans.get(ref.name);
                if(prior!=null&&prior!=required)caller.impossible=true;
                else {if(prior==null&&!caller.stableInputs.contains(ref.name))caller.guardUnproven=true;caller.restrict(ref.name,required);}
            }
            if(fact.integer!=null||fact.reference!=null){
                if(!(actual instanceof IdentifierTree)||!caller.locals.contains(actual.toString()))return false;
                String name=actual.toString(),type=caller.receivers.get(name);
                if(fact.integer!=null){
                    IntegralRange prior=caller.numbers.get(name);if(prior==null)prior=IntegralRange.bounds(type);if(prior==null)return false;
                    IntegralRange next=prior.intersect(fact.integer);
                    if(next==null)caller.impossible=true;
                    else {if(!next.equals(prior)&&!caller.stableInputs.contains(name))caller.guardUnproven=true;caller.numbers.put(name,next);}
                }
                if(fact.reference!=null){
                    // Primitive facts use the non-null marker but are not reference bindings.
                    if(RuntimeTypeRelations.primitive(type))continue;
                    ReferenceValue prior=caller.referenceFacts.get(name);
                    if(ReferenceValue.knownNullness(prior)&&prior.nullness!=fact.reference.nullness)caller.impossible=true;
                    else {if(!ReferenceValue.knownNullness(prior)&&!caller.stableInputs.contains(name))caller.guardUnproven=true;PathValueSemantics.refineReference(caller,name,fact.reference==ReferenceValue.NULL);}
                }
            }
        }
        return true;
    }
}
