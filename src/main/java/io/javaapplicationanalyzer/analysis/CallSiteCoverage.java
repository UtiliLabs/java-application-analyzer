package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.model.AnalysisCoverage;
import io.javaapplicationanalyzer.analysis.MethodExecutionEngine.Evidence;
import java.util.*;

/** 실행별 호출 대상 증거. AST 전체의 명시적 호출·생성·메서드 참조를
 * 보고서/진입점과 독립적으로 열거하고 실제 정적 해석 방문을 대조한다.
 * 정적 후보는 일반 동적 호출/암묵 효과의 완전성 증명이 아니다. */
final class CallSiteCoverage {
    private enum State { UNVISITED, UNRESOLVED, STATIC_CANDIDATE }
    private final Map<Tree,State> sites=new IdentityHashMap<>();
    // A finite execution is only bounded evidence. An unresolved execution
    // must not be hidden by successful static resolution at the same site.
    private final Map<Tree,Evidence> executions=new IdentityHashMap<>();
    private final Map<Tree,Object> declarations=new IdentityHashMap<>(),executedDeclarations=new IdentityHashMap<>();
    private Evidence enumeration=Evidence.PROVEN,producer=Evidence.PROVEN;
    void reset(){sites.clear();executions.clear();declarations.clear();executedDeclarations.clear();enumeration=Evidence.PROVEN;producer=Evidence.PROVEN;}
    void enumerate(Tree node){
        if(node instanceof MethodInvocationTree||node instanceof NewClassTree||node instanceof MemberReferenceTree)
            sites.putIfAbsent(node,State.UNVISITED);
    }
    void incomplete(Evidence reason){enumeration=Evidence.merge(enumeration,reason);}
    void producerFailure(Evidence reason){producer=Evidence.merge(producer,reason);}
    void observe(Tree node,boolean candidate){
        State before=sites.get(node);
        if(before==null){producerFailure(Evidence.UNRESOLVED);return;}
        // 동일 지점의 상충 평가가 확정으로 승격되는 것을 방지한다.
        State next=candidate?State.STATIC_CANDIDATE:State.UNRESOLVED;
        sites.put(node,before==State.UNVISITED||before==next?next:State.UNRESOLVED);
    }
    void observeDeclaration(Tree node,Object declaration){
        observe(node,true);
        Object earlier=declarations.putIfAbsent(node,declaration);
        if(earlier!=null&&earlier!=declaration)sites.put(node,State.UNRESOLVED);
    }
    boolean resolvedDeclaration(Tree node){
        return sites.get(node)==State.STATIC_CANDIDATE&&declarations.containsKey(node);
    }
    /** 같은 AST 지점의 정적 선언과 실제로 바인딩한 선언을 종료 근거와 대조한다. */
    void observeExecution(Tree node,Object declaration,Evidence execution){
        if(!sites.containsKey(node)){producerFailure(Evidence.UNRESOLVED);return;}
        if(declaration!=null){
            Object earlier=executedDeclarations.putIfAbsent(node,declaration);
            if(earlier!=null&&earlier!=declaration)execution=Evidence.merge(execution,Evidence.UNRESOLVED);
        }
        executions.merge(node,execution,Evidence::merge);
    }
    /** 전체 입력 범위에서 실행을 확인한 호출 지점만 기존 선언과 대조하여 승격한다. */
    void certifyClosedExecution(Tree node){
        if(sites.get(node)==State.STATIC_CANDIDATE&&declarations.get(node)!=null
                &&declarations.get(node)==executedDeclarations.get(node)&&executions.get(node)==Evidence.BOUNDED)
            executions.put(node,Evidence.PROVEN);
    }
    AnalysisCoverage.Entry snapshot(boolean inputComplete){
        long observed=0,unresolved=0,certified=0;
        Evidence reason=Evidence.merge(enumeration,producer);
        for(Map.Entry<Tree,State> site:sites.entrySet()){
            Tree node=site.getKey();State state=site.getValue();Evidence execution=executions.get(node);
            Object declared=declarations.get(node),executed=executedDeclarations.get(node);
            if(executed!=null&&declared!=null&&declared!=executed
                    ||execution==Evidence.PROVEN&&(declared==null||executed==null))
                execution=Evidence.merge(execution,Evidence.UNRESOLVED);
            if(state!=State.UNVISITED||execution!=null)observed++;
            if(state!=State.STATIC_CANDIDATE||execution!=null&&execution.unresolved())unresolved++;
            else if(execution==Evidence.PROVEN)certified++;
            if(execution!=null)reason=Evidence.merge(reason,execution);
            if(state==State.UNVISITED&&site.getKey() instanceof MemberReferenceTree)
                reason=Evidence.merge(reason,Evidence.UNSUPPORTED);
        }
        boolean known=inputComplete&&!enumeration.unresolved();
        String detail=reason.unresolved()?"EXPLICIT_CALL_SITES_"+reason.name():!known?"CALL_SITE_ENUMERATION_INCOMPLETE"
                :sites.isEmpty()?"NO_DECLARED_TARGETS":unresolved>0?"EXPLICIT_CALL_SITES_WITHOUT_RESOLVED_TARGET"
                :certified==sites.size()?"EXPLICIT_CALL_TARGETS_AND_EXITS_RECONCILED"
                :executions.isEmpty()?"EXPLICIT_CALL_SITES_STATIC_CANDIDATES_ONLY":"EXPLICIT_CALL_SITES_BOUNDED_EXECUTION_NOT_ALL_RUNTIME_CONTEXTS";
        return new AnalysisCoverage.Entry(AnalysisCoverage.Stage.CALL,
                !known||producer.unresolved()||unresolved>0?AnalysisCoverage.State.PARTIAL:certified==sites.size()?AnalysisCoverage.State.COMPLETE:AnalysisCoverage.State.NOT_PROVEN,
                known?(long)sites.size():null,observed,unresolved,"explicitCallSites",detail);
    }
}
