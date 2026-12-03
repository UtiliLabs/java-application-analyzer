package io.javaapplicationanalyzer.analysis;

import java.util.*;
import java.util.concurrent.CancellationException;
import java.util.function.Function;

/** 자원 획득과 역순 종료를 공통 제어 흐름으로 관리한다.
 * 획득된 객체의 평가 패킷은 이후 변수 재대입과 독립적이다.
 * 종료 효과를 확인하지 못한 경로는 정상 완료로 복원하지 않는다. */
final class ResourceFlow {
    private ResourceFlow() {}
    static final class Acquisition<P,V> {
        final P path;
        final EvaluatedValue<V> resource;
        Acquisition(P path,EvaluatedValue<V> resource){this.path=Objects.requireNonNull(path);this.resource=resource;}
    }
    interface Transfer<S,P,V> {
        FlowCompletion<V> completion(P path);
        void completion(P path,FlowCompletion<V> completion);
        List<Acquisition<P,V>> acquire(S resource,P path);
        List<P> close(EvaluatedValue<V> resource,P path);
        void leaveResources(P path);
        default List<P> mergeFailures(P path,FlowCompletion<V> primary,FlowCompletion<V> close){completion(path,primary.afterCloseFailure(close));return Collections.singletonList(path);}
        default List<Acquisition<P,V>> nullable(Acquisition<P,V> value){return Collections.singletonList(value);}
    }
    /** 이전 자원 목록을 공유하며 분기별 전체 복사를 피한다. */
    private static final class Acquired<V> {
        final EvaluatedValue<V> resource;
        final Acquired<V> previous;
        Acquired(EvaluatedValue<V> resource,Acquired<V> previous){this.resource=resource;this.previous=previous;}
    }
    private static final class Pending<P,V> {
        final P path;
        final Acquired<V> acquired;
        Pending(P path,Acquired<V> acquired){this.path=path;this.acquired=acquired;}
    }
    static <S,P,V> List<P> execute(List<S> resources,P input,Function<P,List<P>> body,Transfer<S,P,V> transfer){
        List<Pending<P,V>> active=Collections.singletonList(new Pending<>(input,null));
        for(S resource:resources){
            List<Pending<P,V>> next=new ArrayList<>();
            for(Pending<P,V> pending:active){
                if(Thread.currentThread().isInterrupted())throw new CancellationException();
                if(transfer.completion(pending.path).terminal()){next.add(pending);continue;}
                for(Acquisition<P,V> acquiredValue:transfer.acquire(resource,pending.path))for(Acquisition<P,V> value:transfer.nullable(acquiredValue)){
                    Acquired<V> acquired=pending.acquired;
                    if(!transfer.completion(value.path).terminal()){
                        if(value.resource==null)throw new IllegalStateException("missing acquired resource");
                        if(value.resource.facts.reference!=ReferenceValue.NULL)acquired=new Acquired<>(value.resource,acquired);
                    }
                    next.add(new Pending<>(value.path,acquired));
                }
            }
            active=next;
        }
        List<P> result=new ArrayList<>();
        for(Pending<P,V> pending:active){
            List<P> exits=transfer.completion(pending.path).terminal()?Collections.singletonList(pending.path):body.apply(pending.path);
            for(Acquired<V> item=pending.acquired;item!=null;item=item.previous){
                List<P> closed=new ArrayList<>();
                for(P exit:exits){
                    if(Thread.currentThread().isInterrupted())throw new CancellationException();
                    FlowCompletion<V> suspended=transfer.completion(exit);
                    if(suspended.kind==FlowCompletion.Kind.ABORTED){closed.add(exit);continue;}
                    transfer.completion(exit,FlowCompletion.normal());
                    for(P after:transfer.close(item.resource,exit)){
                        FlowCompletion<V> close=transfer.completion(after);
                        // 기존 예외가 있으면 close 예외는 suppressed이다. 미확정은 예외로 추정하지 않는다.
                        if(close.kind==FlowCompletion.Kind.NORMAL)
                            transfer.completion(after,suspended);
                        else if(close.kind==FlowCompletion.Kind.THROW&&suspended.kind==FlowCompletion.Kind.THROW){
                            closed.addAll(transfer.mergeFailures(after,suspended,close));continue;
                        }
                        else if(close.kind!=FlowCompletion.Kind.THROW&&close.kind!=FlowCompletion.Kind.ABORTED)
                            transfer.completion(after,FlowCompletion.aborted());
                        closed.add(after);
                    }
                }
                exits=closed;
            }
            for(P exit:exits){transfer.leaveResources(exit);result.add(exit);}
        }
        return result;
    }
}
