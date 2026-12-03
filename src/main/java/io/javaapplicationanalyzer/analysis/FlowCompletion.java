package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.ReturnTree;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.StatementTree;
import java.util.*;

/** Exactly one control-flow outcome. A region can consume its own jump, or
 * resume a suspended completion after a normally completed finally region. */
final class FlowCompletion<V> {
    enum Kind { NORMAL, RETURN, THROW, BREAK, CONTINUE, YIELD, ABORTED }
    private static final FlowCompletion<?> NORMAL=new FlowCompletion<>(Kind.NORMAL,null,null,null,null);
    @SuppressWarnings("unchecked") static <V> FlowCompletion<V> normal(){return (FlowCompletion<V>)NORMAL;}
    private static final FlowCompletion<?> ABORTED=new FlowCompletion<>(Kind.ABORTED,null,null,null,null);
    @SuppressWarnings("unchecked") static <V> FlowCompletion<V> aborted(){return (FlowCompletion<V>)ABORTED;}
    final Kind kind;
    final V value;
    final ValueFacts facts;
    final ReturnTree returnSite;
    final Boolean booleanResult;
    final Set<Object> exceptionLineage;
    final ExceptionOutcome exception;
    final StatementTree target;
    private FlowCompletion(Kind kind,V value,ReturnTree site,Boolean result,Set<Object> lineage){this(kind,value,site,result,lineage,null,ValueFacts.UNKNOWN);}
    private FlowCompletion(Kind kind,V value,ReturnTree site,Boolean result,Set<Object> lineage,StatementTree target,ValueFacts facts){
        this(kind,value,site,result,kind==Kind.THROW?ExceptionOutcome.primary(lineage):null,target,facts,true);
    }
    private FlowCompletion(Kind kind,V value,ReturnTree site,Boolean result,ExceptionOutcome exception,StatementTree target,ValueFacts facts,boolean packet){
        this.target=target;this.facts=Objects.requireNonNull(facts);
        this.kind=kind;this.value=value;this.returnSite=site;this.booleanResult=result;
        this.exception=exception;this.exceptionLineage=exception==null?null:exception.lineage;
    }
    static <V> FlowCompletion<V> returned(ReturnTree site,V value,Boolean result){return returnedPacket(site,value,ValueFacts.UNKNOWN,result);}
    static <V> FlowCompletion<V> returnedPacket(ReturnTree site,V value,ValueFacts facts,Boolean flag){
        if(facts==null)facts=ValueFacts.UNKNOWN;
        Boolean agreed=facts.flag!=null?facts.flag:flag;
        return new FlowCompletion<>(Kind.RETURN,value,Objects.requireNonNull(site),agreed,null,null,new ValueFacts(false,facts.integer,facts.reference,agreed,facts.floating,facts.exception,facts.box,facts.primitiveType));
    }
    static <V> FlowCompletion<V> thrown(Set<Object> lineage){return new FlowCompletion<>(Kind.THROW,null,null,null,lineage);}
    static <V> FlowCompletion<V> thrownPacket(ExceptionOutcome exception){
        return new FlowCompletion<>(Kind.THROW,null,null,null,Objects.requireNonNull(exception),null,ValueFacts.UNKNOWN,true);
    }
    /** 자원 종료 예외는 본문의 기본 예외를 덮어쓰지 않는다. */
    FlowCompletion<V> afterCloseFailure(FlowCompletion<V> close){
        if(kind!=Kind.THROW||close.kind!=Kind.THROW)throw new IllegalStateException("exception completion required");
        return thrownPacket(exception.afterCloseFailure(close.exception));
    }
    static <V> FlowCompletion<V> yielded(V value){return yieldedPacket(value,ValueFacts.UNKNOWN);}
    static <V> FlowCompletion<V> yieldedPacket(V value,ValueFacts facts){return new FlowCompletion<>(Kind.YIELD,value,null,null,null,null,facts==null?ValueFacts.UNKNOWN:facts); }
    static <V> FlowCompletion<V> jump(Kind kind,StatementTree target){if(kind!=Kind.BREAK&&kind!=Kind.CONTINUE)throw new IllegalArgumentException("not a region jump");return new FlowCompletion<>(kind,null,null,null,null,Objects.requireNonNull(target),ValueFacts.UNKNOWN);}
    boolean reaches(Kind expected,StatementTree region){return kind==expected&&target==region;}
    boolean terminal(){return kind!=Kind.NORMAL;}
    boolean normalMethodExit(){return kind==Kind.NORMAL||kind==Kind.RETURN;}
    FlowCompletion<V> withValue(V replacement){
        if(kind==Kind.RETURN)return returnedPacket(returnSite,replacement,facts,booleanResult);
        if(kind==Kind.YIELD)return yieldedPacket(replacement,facts);
        throw new IllegalStateException("no completion value");
    }
    /** Java finally supersedes the suspended transfer only on abrupt completion. */
    static <V> FlowCompletion<V> resume(FlowCompletion<V> suspended,FlowCompletion<V> finished){return finished.terminal()?finished:suspended;}
}
