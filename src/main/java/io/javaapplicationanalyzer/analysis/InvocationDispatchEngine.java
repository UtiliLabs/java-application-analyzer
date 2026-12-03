package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** Common dispatch execution. Candidate enumeration, runtime correlation and
 * effect publication eligibility are shared by all provenance domains. */
final class InvocationDispatchEngine {
    private InvocationDispatchEngine(){}
    interface Transfer<V> {
        CallEffects.Outcome<V> inspect(InvocationResolver.Target target,boolean summarize);
        void candidate(InvocationResolver.Target target);
        boolean limited();
    }
    static final class Result<V> {
        final CallEffects.Outcome<V> joined;
        final List<CallEffects.Outcome<V>> alternatives;
        final boolean correlated;
        Result(CallEffects.Outcome<V> joined,List<CallEffects.Outcome<V>> alternatives,boolean correlated){this.joined=joined;this.alternatives=alternatives;this.correlated=correlated;}
    }
    static <V> Result<V> execute(InvocationResolver.Dispatch dispatch,InvocationResolver.Target declared,
            boolean bodyAvailable,String receiverBinding,boolean receiverWithoutOrigin,FlowPath<V> caller,CallEffects<V> effects,Transfer<V> transfer){
        boolean correlated=dispatch.exhaustive&&receiverWithoutOrigin&&receiverBinding!=null&&caller!=null
                &&caller.referenceFacts.get(receiverBinding)==ReferenceValue.NON_NULL&&!dispatch.runtimeCandidates.isEmpty();
        List<CallEffects.Outcome<V>> outcomes=new ArrayList<>();
        if(correlated){
            for(InvocationResolver.RuntimeCandidate candidate:dispatch.runtimeCandidates){
                if(transfer.limited())break;
                transfer.candidate(candidate.target);
                outcomes.add(transfer.inspect(candidate.target,true).forReceiver(receiverBinding,candidate.runtime));
            }
        }else if(!dispatch.alternatives.isEmpty()){
            if(bodyAvailable&&!dispatch.exhaustive)transfer.inspect(declared,false);
            for(InvocationResolver.Target candidate:dispatch.alternatives){
                if(transfer.limited())break;
                transfer.candidate(candidate);
                CallEffects.Outcome<V> outcome=transfer.inspect(candidate,dispatch.exhaustive&&receiverWithoutOrigin);
                if(dispatch.exhaustive)outcomes.add(outcome);
            }
        }
        if(!dispatch.exhaustive||caller==null||transfer.limited()||outcomes.size()!=(correlated?dispatch.runtimeCandidates.size():dispatch.alternatives.size()))
            return new Result<>(CallEffects.Outcome.unknown(),Collections.emptyList(),false);
        CallEffects.Outcome<V> joined=effects.joinCandidates(outcomes,caller.values);
        List<CallEffects.Outcome<V>> alternatives=effects.splitCandidates(outcomes,caller.values);
        return new Result<>(joined,alternatives,correlated);
    }
}
