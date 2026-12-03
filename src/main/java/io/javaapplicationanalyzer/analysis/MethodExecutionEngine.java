package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.BranchValue;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.ConditionPath;
import io.javaapplicationanalyzer.analysis.ReferenceValue.Nullness;
import java.util.*;

/** 메서드 실행의 단일 진입점. 구문 계획, 경로 스케줄링, 스코프 수명 및
 * 종료 전이는 값 도메인과 독립적이다. 어댑터는 값 해석과 증거만 제공한다. */
final class MethodExecutionEngine<V> {
    interface Domain<V> {
        StatementFlow<V> statements();
        boolean allow(int nesting, boolean valueSwitch);
        default boolean completeLoopProof(){return false;}
        void bind(FlowPath<V> path);
        void limit();
        void diagnostic(Tree site, String message);
        String location(Tree site);
        String captureName();
        void prepare(StatementTree site, FlowPath<V> path);
        List<ConditionPath<FlowPath<V>>> conditions(ExpressionTree site, FlowPath<V> path, int nesting, String label);
        List<BranchValue<FlowPath<V>,V>> values(ExpressionTree site, FlowPath<V> path, int nesting);
        String switchResultType(SwitchExpressionTree site,FlowPath<V> path);
        List<BranchValue<FlowPath<V>,V>> convertSwitchResult(ExpressionTree operand,String target,BranchValue<FlowPath<V>,V> value);
        String switchSelectorType(ExpressionTree selector,FlowPath<V> path);
        boolean knownPatternValue(V value);
        boolean allocatedPatternValue(V value);
        Boolean matchPattern(ExpressionTree label,V value,String exactType,FlowPath<V> path);
        Boolean catches(CatchTree handler, FlowCompletion<V> thrown);
        Set<Object> nullPointer();
        Object assertionOwner();
        Set<Object> assertionError();
        Set<Object> selfSuppressionError();
        List<FlowPath<V>> close(TryTree site, EvaluatedValue<V> resource, FlowPath<V> path);
        void resumed(TryTree site, FlowPath<V> exit, FlowCompletion<V> suspended, boolean empty);
        boolean pure(ExpressionTree expression);
        Boolean fixed(ExpressionTree expression, FlowPath<V> path);
        FlowPath<V> restrict(FlowPath<V> path,ExpressionTree expression,boolean truth,String label);
        boolean stableFormula(ExpressionTree expression);
        void bindElement(VariableTree variable,V collection,FlowPath<V> path,Tree loop);
    }
    private final MethodControlPlan plan;
    private final Domain<V> domain;
    private final StatementFlow<V> leaf;
    private final ControlFlowExecutor<StatementTree,FlowPath<V>> graph=new ControlFlowExecutor<>();
    private String switchTarget;

    MethodExecutionEngine(MethodControlPlan plan,Domain<V> domain){
        this.plan=Objects.requireNonNull(plan);this.domain=Objects.requireNonNull(domain);
        this.leaf=Objects.requireNonNull(domain.statements());
    }
    /** 방문 증거의 강도와 종료를 막은 원인을 실행 상태에 남긴다. 순서는 병합 우선순위다. */
    enum Evidence {
        UNVISITED, BOUNDED, PROVEN, UNRESOLVED, UNSUPPORTED, LIMIT, ERROR;

        boolean unresolved(){return ordinal()>=UNRESOLVED.ordinal();}
        static Evidence merge(Evidence first,Evidence second){return first.ordinal()>=second.ordinal()?first:second;}
    }

    static Evidence evidence(List<? extends FlowPath<?>> paths,boolean incomplete,boolean limited){
        if(limited)return Evidence.LIMIT;
        return exits(paths,false).evidence(incomplete,false);
    }

    /** 종료 경로의 누락과 종료 경로 내부의 불명확한 효과를 따로 다룬다. */
    static final class ExitEvidence {
        final boolean pathsComplete, effectsResolved;
        ExitEvidence(boolean pathsComplete,boolean effectsResolved){this.pathsComplete=pathsComplete;this.effectsResolved=effectsResolved;}
        Evidence evidence(boolean incomplete,boolean limited){
            return limited?Evidence.LIMIT:!incomplete&&pathsComplete&&effectsResolved?Evidence.BOUNDED:Evidence.UNRESOLVED;
        }
    }

    static ExitEvidence exits(List<? extends FlowPath<?>> paths,boolean requiresReturn){
        boolean feasible=false,complete=true,resolved=true;
        for(FlowPath<?> path:paths){
            if(!path.feasible())continue;
            feasible=true;
            FlowCompletion<?> exit=path.completion;
            boolean normal=requiresReturn?exit.kind==FlowCompletion.Kind.RETURN&&exit.returnSite.getExpression()!=null:exit.normalMethodExit();
            complete&=!path.values.failed()&&(normal||path.thrown());
            resolved&=!path.effectsUnknown&&!path.guardUnproven&&!path.uncertainReachability
                    &&(normal||path.thrown()&&exit.exception.hasTypeEvidence()&&exit.exception.secondaryComplete);
        }
        return new ExitEvidence(feasible&&complete,resolved);
    }
    List<FlowPath<V>> run(List<? extends StatementTree> statements,List<FlowPath<V>> initial,int nesting){
        return graph.executeGraph(plan.sequence(statements),initial,FlowPath::terminal,path->{
            if(path.values.failed()){domain.diagnostic(null,"객체 상태 분석 상한 또는 불일치");path.abort();return false;}
            if(!domain.allow(nesting,false)){domain.limit();path.abort();return false;}return true;
        },new ControlFlowExecutor.GraphTransfer<StatementTree,FlowPath<V>>(){
            public void prepare(StatementTree site,FlowPath<V> path){domain.bind(path);domain.prepare(site,path);}
            public List<ControlFlowExecutor.Choice<FlowPath<V>>> choose(StatementTree site,FlowPath<V> path){
                IfTree branch=(IfTree)site;
                List<ControlFlowExecutor.Choice<FlowPath<V>>> out=new ArrayList<>();
                for(ConditionPath<FlowPath<V>> choice:domain.conditions(branch.getCondition(),path,0,"IF "+domain.location(site))){
                    if(!choice.path.terminal())PatternScope.retainPatterns(path,choice.path,PatternScope.patternScope(branch.getCondition(),choice.truth,0));
                    out.add(new ControlFlowExecutor.Choice<>(choice.path,choice.truth));
                }return out;
            }
            public List<FlowPath<V>> scope(ControlFlowExecutor.Region<StatementTree> region,FlowPath<V> path){return scoped(region.statements,path,nesting+1);}
            public void finishBranch(StatementTree site,FlowPath<V> input,List<FlowPath<V>> exits){Map<String,TypePatternTree> allowed=PatternScope.normalPatternScope((IfTree)site);for(FlowPath<V> exit:exits)PatternScope.retainPatterns(input,exit,allowed);}
            public void finishLabel(StatementTree site,List<FlowPath<V>> exits){for(FlowPath<V> exit:exits)if(exit.completion.reaches(FlowCompletion.Kind.BREAK,site))exit.completion=FlowCompletion.normal();}
            public List<FlowPath<V>> structured(ControlFlowExecutor.Kind kind,StatementTree site,FlowPath<V> path){
                switch(kind){
                    case MONITOR:return monitorRegion((SynchronizedTree)site,path,nesting+1);
                    case ASSERT:return assertionRegion((AssertTree)site,path,nesting+1);
                    case TRY:return tryRegion((TryTree)site,path,nesting+1);
                    case SWITCH:return switchRegion((SwitchTree)site,path,nesting+1);
                    case LOOP:LoopPlan loop=plan.loop(site);return loop==null?null:loopRegion(site,loop,path,nesting+1);
                    default:throw new IllegalArgumentException("not a control region");
                }
            }
            public List<FlowPath<V>> unsupported(StatementTree site,FlowPath<V> path){path.abort();domain.diagnostic(site,"미지원 제어 또는 변경으로 데이터 흐름 중단");return Collections.singletonList(path);}
            public List<FlowPath<V>> apply(StatementTree site,FlowPath<V> path){
                String target=switchTarget;
                if(target!=null&&site instanceof YieldTree)
                    return leaf.execute(plan.leaf(site),path,(operand,value)->domain.convertSwitchResult(operand,target,value));
                return leaf.execute(plan.leaf(site),path);
            }
        });
    }
    private List<FlowPath<V>> scoped(List<? extends StatementTree> statements,FlowPath<V> path,int nesting){
        if(!path.feasible())return Collections.emptyList();
        MethodControlPlan.ScopePlan scope=plan.scopePlan(statements);
        FlowPath.ScopeFrame<V> frame=new FlowPath.ScopeFrame<>(path,scope.declarations,scope.patterns);
        List<FlowPath<V>> out=run(statements,Collections.singletonList(path),nesting);
        for(FlowPath<V> exit:out)frame.leave(exit);return out;
    }
    private List<FlowPath<V>> body(StatementTree site,FlowPath<V> path,int nesting){
        if(!path.feasible())return Collections.emptyList();
        if(site==null)return Collections.singletonList(path);
        return scoped(site instanceof BlockTree?((BlockTree)site).getStatements():Collections.singletonList(site),path,nesting);
    }
    /** The monitor expression is evaluated exactly once. Model the Java null
     * failure and lexical exits; this is not an inter-thread scheduling proof. */
    private List<FlowPath<V>> monitorRegion(SynchronizedTree site,FlowPath<V> path,int nesting){
        List<FlowPath<V>> result=new ArrayList<>();
        for(BranchValue<FlowPath<V>,V> value:domain.values(site.getExpression(),path,nesting)){
            FlowPath<V> evaluated=value.path;
            if(evaluated.terminal()){result.add(evaluated);continue;}
            ReferenceValue reference=value.facts==null?null:value.facts.reference;
            if(reference==ReferenceValue.NULL){evaluated.completion=FlowCompletion.thrown(domain.nullPointer());result.add(evaluated);continue;}
            if(reference!=ReferenceValue.NON_NULL){
                // Without a proven reference state, both outcomes are possible.
                // Do not certify path completeness or assume a thread interleaving.
                if(!domain.allow(nesting,false)){domain.limit();evaluated.abort();result.add(evaluated);continue;}
                FlowPath<V> failure=evaluated.fork("MONITOR NULL "+domain.location(site));
                failure.completion=FlowCompletion.thrown(domain.nullPointer());failure.effectsUnknown=true;result.add(failure);
                evaluated=evaluated.fork("MONITOR NONNULL "+domain.location(site));evaluated.effectsUnknown=true;
                domain.diagnostic(site,"monitor 참조의 null 여부 미확정; 가능한 정상/예외 경로 분리");
            }
            result.addAll(scoped(site.getBlock().getStatements(),evaluated,nesting));
        }
        return result;
    }
    /** Assertions may be disabled by the target JVM. In the absence of
     * runtime evidence, preserve both alternatives and the class-local mode. */
    private List<FlowPath<V>> assertionRegion(AssertTree site,FlowPath<V> path,int nesting){
        List<FlowPath<V>> exits=new ArrayList<>();Object owner=domain.assertionOwner();Boolean enabled=path.assertionModes.get(owner);
        FlowPath<V> active=path;
        if(!Boolean.TRUE.equals(enabled)){
            FlowPath<V> disabled=path.fork("ASSERT DISABLED "+domain.location(site));disabled.assertionModes.put(owner,false);exits.add(disabled);
            if(Boolean.FALSE.equals(enabled))return exits;
            if(!domain.allow(nesting,false)){domain.limit();path.abort();exits.add(path);return exits;}
            active=path.fork("ASSERT ENABLED "+domain.location(site));active.assertionModes.put(owner,true);
            // Both JVM configuration alternatives are explicit; the mode is
            // carried in call exit packets, rather than treated as a guessed condition.
        }
        for(ConditionPath<FlowPath<V>> condition:domain.conditions(site.getCondition(),active,nesting,"ASSERT "+domain.location(site))){
            FlowPath<V> branch=condition.path;
            PatternScope.retainPatterns(path,branch,Collections.emptyMap());
            if(branch.terminal()||condition.truth){exits.add(branch);continue;}
            if(site.getDetail()==null){branch.completion=FlowCompletion.thrown(domain.assertionError());exits.add(branch);continue;}
            for(BranchValue<FlowPath<V>,V> detail:domain.values(site.getDetail(),branch,nesting)){
                if(!detail.path.terminal())detail.path.completion=FlowCompletion.thrown(domain.assertionError());exits.add(detail.path);
            }
        }
        return exits;
    }
    private List<FlowPath<V>> tryRegion(TryTree site,FlowPath<V> path,int nesting){
        ControlFlowExecutor.TryRegion<StatementTree,CatchTree> region=plan.exceptionRegion(site);
        if(region==null||!region.supported)return null;
        Set<String> names=new LinkedHashSet<>();
        for(StatementTree resource:region.resources)if(resource instanceof VariableTree)names.add(((VariableTree)resource).getName());
        FlowPath.ScopeFrame<V> resources=new FlowPath.ScopeFrame<>(path,names,Collections.emptySet());
        return graph.executeTry(region,path,new ControlFlowExecutor.ExceptionTransfer<StatementTree,CatchTree,FlowPath<V>,V>(){
            public List<ResourceFlow.Acquisition<FlowPath<V>,V>> acquire(StatementTree resource,FlowPath<V> entry){
                List<ResourceFlow.Acquisition<FlowPath<V>,V>> result=new ArrayList<>();
                if(resource instanceof VariableTree){
                    String name=((VariableTree)resource).getName();
                    for(FlowPath<V> out:run(Collections.singletonList(resource),Collections.singletonList(entry),nesting))
                        result.add(new ResourceFlow.Acquisition<>(out,new EvaluatedValue<>(out.values.get(name),new ValueFacts(false,null,out.referenceFacts.get(name),null))));
                }else for(BranchValue<FlowPath<V>,V> value:domain.values(((ExpressionStatementTree)resource).getExpression(),entry,nesting))
                    result.add(new ResourceFlow.Acquisition<>(value.path,new EvaluatedValue<>(value.origin,value.facts==null?ValueFacts.UNKNOWN:value.facts)));
                return result;
            }
            public List<FlowPath<V>> close(EvaluatedValue<V> resource,FlowPath<V> exit){return domain.close(site,resource,exit);}
            public List<ResourceFlow.Acquisition<FlowPath<V>,V>> nullable(ResourceFlow.Acquisition<FlowPath<V>,V> value){
                if(value.path.terminal()||value.resource==null||ReferenceValue.knownNullness(value.resource.facts.reference)
                        ||value.path.valueDomain.allocation(value.resource.origin))return Collections.singletonList(value);
                if(!domain.allow(nesting,false)){domain.limit();value.path.abort();return Collections.singletonList(value);}
                FlowPath<V> absent=value.path.fork("RESOURCE NULL "+domain.location(site)),present=value.path.fork("RESOURCE NONNULL "+domain.location(site));
                absent.guardUnproven=true;present.guardUnproven=true;
                domain.diagnostic(site,"자원 null 여부 미확정; 종료 생략/종료 경로 분리");
                return Arrays.asList(new ResourceFlow.Acquisition<>(absent,new EvaluatedValue<>(null,new ValueFacts(false,null,ReferenceValue.NULL,null))),new ResourceFlow.Acquisition<>(present,new EvaluatedValue<>(value.resource.origin,new ValueFacts(false,null,ReferenceValue.NON_NULL,null))));
            }
            public List<FlowPath<V>> mergeFailures(FlowPath<V> exit,FlowCompletion<V> primary,FlowCompletion<V> close){
                Boolean same=primary.exception.sameIdentity(close.exception);
                if(Boolean.FALSE.equals(same)){exit.completion=primary.afterCloseFailure(close);return Collections.singletonList(exit);}
                if(Boolean.TRUE.equals(same)){exit.completion=FlowCompletion.thrownPacket(ExceptionOutcome.fresh(domain.selfSuppressionError()));return Collections.singletonList(exit);}
                if(!domain.allow(nesting,false)){domain.limit();exit.abort();return Collections.singletonList(exit);}
                FlowPath<V> distinct=exit.fork("CLOSE DISTINCT THROWABLE "+domain.location(site));
                FlowPath<V> self=exit.fork("CLOSE SELF SUPPRESSION "+domain.location(site));
                distinct.completion=primary.afterCloseFailure(close);self.completion=FlowCompletion.thrownPacket(ExceptionOutcome.fresh(domain.selfSuppressionError()));
                distinct.guardUnproven=true;self.guardUnproven=true;
                domain.diagnostic(site,"자원 종료 예외 identity 미확정");return Arrays.asList(distinct,self);
            }
            public void leaveResources(FlowPath<V> exit){resources.leave(exit);}
            public FlowCompletion<V> completion(FlowPath<V> value){return value.completion;}
            public void completion(FlowPath<V> value,FlowCompletion<V> completion){value.completion=completion;}
            public List<FlowPath<V>> scope(ControlFlowExecutor.Region<StatementTree> body,FlowPath<V> value){return scoped(body.statements,value,nesting);}
            public Boolean matches(CatchTree handler,FlowCompletion<V> thrown){return domain.catches(handler,thrown);}
            public FlowPath<V> possibleHandler(FlowPath<V> pending){
                if(!domain.allow(nesting,false)){domain.limit();pending.abort();return null;}
                pending.guardUnproven=true;pending.uncertainReachability=true;
                domain.diagnostic(site,"catch 대상 예외 타입 미확정; 일치/불일치 경로 분리");
                return pending.fork("POSSIBLE CATCH "+domain.location(site));
            }
            public List<FlowPath<V>> handle(ControlFlowExecutor.Handler<StatementTree,CatchTree> handler,FlowPath<V> pending){
                CatchTree selected=handler.key;FlowPath<V> entry=pending.fork("CATCH "+domain.location(selected));entry.completion=FlowCompletion.normal();String name=selected.getParameter().getName();
                FlowPath.ScopeFrame<V> frame=new FlowPath.ScopeFrame<>(entry,Collections.singleton(name),Collections.emptySet());
                entry.rebind(name);entry.referenceFacts.put(name,ReferenceValue.NON_NULL);entry.floating.remove(name);entry.exceptions.remove(name);entry.boxes.remove(name);entry.runtimeTypes.remove(name);if(pending.completion.exception!=null)entry.exceptions.put(name,pending.completion.exception);entry.values.remove(name);entry.receivers.put(name,"<exception>");entry.numbers.remove(name);entry.booleans.remove(name);entry.patternBindings.remove(name);entry.locals.add(name);
                List<FlowPath<V>> exits=scope(handler.body,entry);for(FlowPath<V> exit:exits)frame.leave(exit);return exits;
            }
            public FlowPath<V> cleanup(FlowPath<V> pending){return pending.fork("FINALLY "+domain.location(site));}
            public void resumed(FlowPath<V> exit,FlowCompletion<V> suspended,ControlFlowExecutor.Region<StatementTree> cleanup){domain.resumed(site,exit,suspended,cleanup.statements.isEmpty());}
        });
    }
    private List<FlowPath<V>> switchRegion(SwitchTree site,FlowPath<V> path,int nesting){
        ControlFlowExecutor.SwitchRegion<StatementTree> region=plan.switchRegion(site);
        if(region==null)return null;
        boolean pattern=hasPattern(site.getCases());
        List<ControlFlowExecutor.CaseChoice<FlowPath<V>>> choices=pattern
                ?patternCases(site.getExpression(),site.getCases(),path,nesting)
                :literalCases(site.getExpression(),site.getCases(),path,false,nesting,domain.location(site));
        return graph.executeSwitch(site,region,path,choices,new ControlFlowExecutor.SwitchTransfer<StatementTree,FlowPath<V>,V>(){
            public FlowCompletion<V> completion(FlowPath<V> p){return p.completion;}
            public void completion(FlowPath<V> p,FlowCompletion<V> c){p.completion=c;}
            public List<FlowPath<V>> scope(ControlFlowExecutor.Region<StatementTree> body,FlowPath<V> p){return scoped(body.statements,p,nesting);}
            public void leave(FlowPath<V> before,FlowPath<V> after){if(pattern)PatternScope.retainPatterns(before,after,Collections.emptyMap());}
        });
    }
    List<BranchValue<FlowPath<V>,V>> switchValue(SwitchExpressionTree site,FlowPath<V> path,int nesting){
        if(!domain.allow(nesting,true)){domain.limit();path.abort();return Collections.singletonList(new BranchValue<>(path,null));}
        ControlFlowExecutor.ValueSwitchRegion<StatementTree,ExpressionTree> region=plan.valueSwitchRegion(site);
        List<ControlFlowExecutor.CaseChoice<FlowPath<V>>> choices=null;
        if(region!=null)choices=hasPattern(site.getCases())&&region.statements.rules
                ?patternCases(site.getExpression(),site.getCases(),path,nesting)
                :literalCases(site.getExpression(),site.getCases(),path,true,nesting,domain.location(site));
        if(choices==null){path.abort();domain.diagnostic(site,"switch 식의 복합 라벨·선택자 또는 yield 흐름 미해결");return Collections.singletonList(new BranchValue<>(path,null));}
        String target=domain.switchResultType(site,path);
        String enclosing=switchTarget;
        switchTarget=target;
        try{return graph.executeValueSwitch(region,path,choices,new ControlFlowExecutor.ValueSwitchTransfer<StatementTree,ExpressionTree,FlowPath<V>,V>(){
            public FlowCompletion<V> completion(FlowPath<V> p){return p.completion;}
            public void completion(FlowPath<V> p,FlowCompletion<V> c){p.completion=c;}
            public List<BranchValue<FlowPath<V>,V>> value(ExpressionTree e,FlowPath<V> p){
                List<BranchValue<FlowPath<V>,V>> values=domain.values(e,p,nesting+1);
                if(target==null)return values;
                List<BranchValue<FlowPath<V>,V>> converted=new ArrayList<>();
                for(BranchValue<FlowPath<V>,V> value:values){
                    if(value.path.terminal())converted.add(value);
                    else converted.addAll(domain.convertSwitchResult(e,target,value));
                }
                return converted;
            }
            public List<FlowPath<V>> scope(ControlFlowExecutor.Region<StatementTree> r,FlowPath<V> p){return scoped(r.statements,p,nesting+1);}
            public V yielded(FlowPath<V> p){return p.values.current(p.completion.value);}
            public void unresolved(FlowPath<V> p,int index){p.abort();domain.diagnostic(index<0?site:site.getCases().get(index),index<0?"switch 식 일치 분기 미해결":"switch 식 yield 경로 미해결");}
            public void leave(FlowPath<V> before,FlowPath<V> after){PatternScope.retainPatterns(before,after,Collections.emptyMap());}
        });}finally{switchTarget=enclosing;}
    }

    private static boolean hasPattern(List<? extends CaseTree> cases){
        return cases.stream().anyMatch(c->c.getExpressions().stream().anyMatch(x->x instanceof TypePatternTree||x instanceof RecordPatternTree));
    }

    /** 선택자를 한 번 평가하고 그 값과 Heap을 각 실제 분기에 전달한다. */
    private List<ControlFlowExecutor.CaseChoice<FlowPath<V>>> literalCases(ExpressionTree selector,List<? extends CaseTree> cases,
            FlowPath<V> path,boolean requireDefault,int nesting,String location){
        selector=PathValueSemantics.unwrap(selector);
        String declared=domain.switchSelectorType(selector,path);
        SwitchPlan selection=SwitchPlan.plan(cases,declared,requireDefault);
        if(selection==null)return null;
        return literalChoices(selector,path,nesting,location,selection,"java.lang.String".equals(declared));
    }

    private List<ControlFlowExecutor.CaseChoice<FlowPath<V>>> literalChoices(ExpressionTree selector,FlowPath<V> path,
            int nesting,String location,SwitchPlan selection,boolean stringSelector){
        if(nesting>16){domain.limit();path.abort();return Collections.singletonList(new ControlFlowExecutor.CaseChoice<>(-1,path));}
        selector=PathValueSemantics.unwrap(selector);
        List<ControlFlowExecutor.CaseChoice<FlowPath<V>>> out=new ArrayList<>();
        // 문자열 내용을 경로 상태에 저장하지 않아 조건식에서는 선택된 원문 리터럴을 바로 대조한다.
        if(stringSelector&&selector instanceof ConditionalExpressionTree){
            ConditionalExpressionTree choice=(ConditionalExpressionTree)selector;
            for(ConditionPath<FlowPath<V>> condition:domain.conditions(choice.getCondition(),path,nesting,"SWITCH SELECTOR "+location)){
                if(condition.path.terminal())out.add(new ControlFlowExecutor.CaseChoice<>(-1,condition.path));
                else out.addAll(literalChoices(condition.truth?choice.getTrueExpression():choice.getFalseExpression(),
                        condition.path,nesting+1,location,selection,true));
            }
            return out;
        }
        String name=selector instanceof IdentifierTree?selector.toString():null;
        String local=name!=null&&path.locals.contains(name)?name:null;
        Object literal=SwitchPlan.literal(selector);
        for(BranchValue<FlowPath<V>,V> choice:domain.values(selector,path,nesting+1)){
            FlowPath<V> branch=choice.path;
            if(branch.terminal()){out.add(new ControlFlowExecutor.CaseChoice<>(-1,branch));continue;}
            ValueFacts facts=choice.facts==null?ValueFacts.UNKNOWN:choice.facts;
            if(selection.nullableSelector){
                Nullness nullness=facts.reference==null?PathValueSemantics.nullness(selector,branch):facts.reference.nullness;
                if(nullness!=Nullness.NON_NULL)out.add(nullCase(branch,local,selection.nullIndex,location));
                if(nullness==Nullness.NULL)continue;
            }
            ValueFacts scalar=facts.box==null?facts:facts.box.payload;
            Object known=literal==null?IntegralSemantics.exact(scalar):literal;
            for(int index:selection.select(known)){
                IntegralRange range=selection.numeric()?selection.refine(index,scalar.integer):null;
                if(selection.numeric()&&range==null)continue;
                FlowPath<V> selected=branch.fork(index<0?"SWITCH "+location+" NO_MATCH":selection.condition(location,index));
                if(selection.nullableSelector&&local!=null)PathValueSemantics.refineReference(selected,local,false);
                if(range!=null&&local!=null&&!selection.nullableSelector)selected.numbers.put(local,range);
                out.add(new ControlFlowExecutor.CaseChoice<>(index,selected));
            }
        }
        return out;
    }

    /** 패턴의 타입·분해는 도메인이 해석하고 라벨 순서, guard와 종료 상태는 실행기가 처리한다. */
    private List<ControlFlowExecutor.CaseChoice<FlowPath<V>>> patternCases(ExpressionTree selector,List<? extends CaseTree> cases,
            FlowPath<V> path,int nesting){
        if(cases.isEmpty()||cases.size()>64||nesting>16)return null;
        int defaultIndex=-1,nullIndex=-1;
        for(int i=0;i<cases.size();i++){
            CaseTree c=cases.get(i);
            List<? extends ExpressionTree> labels=c.getExpressions();
            if(c.getStatements()!=null||c.getBody()==null||labels.size()>1)return null;
            if(c.isDefault()){
                if(defaultIndex>=0||c.getGuard()!=null)return null;
                defaultIndex=i;
            }
            if(labels.isEmpty()){if(!c.isDefault())return null;}
            else if(labels.get(0).getKind()==Tree.Kind.NULL_LITERAL){
                if(nullIndex>=0||c.getGuard()!=null)return null;
                nullIndex=i;
            }else if(c.isDefault()||!(labels.get(0) instanceof TypePatternTree||labels.get(0) instanceof RecordPatternTree))return null;
        }
        List<ControlFlowExecutor.CaseChoice<FlowPath<V>>> result=new ArrayList<>();
        ExpressionTree unwrapped=PathValueSemantics.unwrap(selector);
        String local=unwrapped instanceof IdentifierTree&&path.locals.contains(unwrapped.toString())?unwrapped.toString():null;
        String location=domain.location(selector);
        for(BranchValue<FlowPath<V>,V> selected:domain.values(selector,path,nesting+1)){
            FlowPath<V> initial=selected.path;
            if(initial.terminal()){result.add(new ControlFlowExecutor.CaseChoice<>(-1,initial));continue;}
            ReferenceValue fact=selected.facts==null?null:selected.facts.reference;
            if(fact==null)fact=PathValueSemantics.referenceFact(selector,initial);
            String exact=fact==null?null:fact.exactType;
            Nullness nullness=fact==null?null:fact.nullness;
            if(nullness==Nullness.NULL){result.add(nullCase(initial,local,nullIndex,location));continue;}
            if(exact==null&&!domain.knownPatternValue(selected.origin)){
                initial.abort();
                domain.diagnostic(selector,"switch 식 또는 문장 선택자 타입·값 미해결");
                result.add(new ControlFlowExecutor.CaseChoice<>(-1,initial));
                continue;
            }
            if(nullness!=Nullness.NON_NULL&&!domain.allocatedPatternValue(selected.origin))
                result.add(nullCase(initial,local,nullIndex,location));
            List<FlowPath<V>> pending=new ArrayList<>();
            FlowPath<V> nonNull=initial.fork("SWITCH NONNULL "+location);
            if(local!=null)PathValueSemantics.refineReference(nonNull,local,false);
            pending.add(nonNull);
            for(int i=0;i<cases.size()&&!pending.isEmpty();i++){
                if(i==defaultIndex||i==nullIndex)continue;
                CaseTree item=cases.get(i);
                ExpressionTree label=item.getExpressions().get(0);
                List<FlowPath<V>> next=new ArrayList<>();
                for(FlowPath<V> prior:pending){
                    if(!domain.allow(nesting,true)){
                        domain.limit();prior.abort();
                        result.add(new ControlFlowExecutor.CaseChoice<>(-1,prior));
                        continue;
                    }
                    String caseLocation=domain.location(item);
                    FlowPath<V> matched=prior.fork("SWITCH CASE "+caseLocation);
                    Boolean applies=domain.matchPattern(label,selected.origin,exact,matched);
                    if(Boolean.FALSE.equals(applies)){next.add(prior);continue;}
                    if(applies==null){
                        prior.abort();
                        domain.diagnostic(item,"switch 패턴 타입·분해 미해결");
                        result.add(new ControlFlowExecutor.CaseChoice<>(-1,prior));
                        continue;
                    }
                    if(item.getGuard()==null)result.add(new ControlFlowExecutor.CaseChoice<>(i,matched));
                    else for(ConditionPath<FlowPath<V>> choice:domain.conditions(item.getGuard(),matched,0,"SWITCH GUARD "+caseLocation)){
                        FlowPath<V> guard=choice.path;
                        if(guard.terminal())result.add(new ControlFlowExecutor.CaseChoice<>(-1,guard));
                        else if(choice.truth)result.add(new ControlFlowExecutor.CaseChoice<>(i,guard));
                        else {PatternScope.retainPatterns(prior,guard,Collections.emptyMap());next.add(guard);}
                    }
                }
                pending=next;
            }
            for(FlowPath<V> remaining:pending){
                if(defaultIndex<0){remaining.abort();domain.diagnostic(selector,"switch 패턴의 일치 분기 미해결");}
                result.add(new ControlFlowExecutor.CaseChoice<>(defaultIndex,remaining));
            }
        }
        return result;
    }

    private ControlFlowExecutor.CaseChoice<FlowPath<V>> nullCase(FlowPath<V> input,String local,int index,String location){
        FlowPath<V> nil=input.fork("SWITCH NULL "+location);
        if(local!=null)PathValueSemantics.refineReference(nil,local,true);
        if(index<0)nil.completion=FlowCompletion.thrown(domain.nullPointer());
        return new ControlFlowExecutor.CaseChoice<>(index,nil);
    }
    private List<FlowPath<V>> loopRegion(StatementTree site,LoopPlan loop,FlowPath<V> path,int nesting){
        String label=(site instanceof ForLoopTree?"FOR ":site instanceof EnhancedForLoopTree?"ENHANCED FOR ":loop.firstBody?"DO ":"WHILE ")+domain.location(site);
        Set<String> names=new LinkedHashSet<>();for(StatementTree stmt:loop.initializers)if(stmt instanceof VariableTree)names.add(((VariableTree)stmt).getName());
        if(loop.element!=null)names.add(loop.element.getName());
        FlowPath.ScopeFrame<V> frame=new FlowPath.ScopeFrame<>(path,names,Collections.emptySet());
        String captured=domain.captureName();List<FlowPath<V>> entries=new ArrayList<>();
        if(loop.element!=null){for(BranchValue<FlowPath<V>,V> value:domain.values(loop.iterable,path,0)){if(value.origin!=null)value.path.values.put(captured,value.origin);entries.add(value.path);}}
        else entries.addAll(run(loop.initializers,Collections.singletonList(path),nesting));
        LoopPlan.Counter counter=loop.condition==null||domain.pure(loop.condition)?loop.counter:null;
        if(counter!=null&&counter.boundName!=null){String type=path.receivers.get(counter.boundName);if(type==null||!type.matches("int|short|byte|char"))counter=null;}
        List<FlowPath<V>> exits=new ArrayList<>();
        for(FlowPath<V> entry:entries){
            if(entry.terminal()){exits.add(entry);continue;}
            if(counter!=null)entry.numbers.put(counter.name,new IntegralRange(counter.start,counter.start));
            int exact=counter!=null&&counter.count()>=0&&counter.count()<=16?(int)counter.count():-1;
            exits.addAll(loopEdges(site,loop,entry,exact>=0||counter!=null&&counter.step==1?counter:null,exact,captured,label,nesting));
        }
        for(FlowPath<V> out:exits){out.values.remove(captured);frame.leave(out);}return exits;
    }
    private List<FlowPath<V>> loopEdges(StatementTree site,LoopPlan loop,FlowPath<V> entry,LoopPlan.Counter counter,int exactCount,String captured,String label,int nesting){
        final boolean pure=loop.condition==null||domain.pure(loop.condition);
        return graph.executeLoop(site,entry,loop.firstBody,exactCount,32,new ControlFlowExecutor.LoopTransfer<FlowPath<V>,V>(){
            boolean reportedApproximation,reportedCycle;
            public FlowCompletion<V> completion(FlowPath<V> p){return p.completion;}
            public void completion(FlowPath<V> p,FlowCompletion<V> c){p.completion=c;}
            public boolean feasible(FlowPath<V> p){return p.feasible();}
            public boolean allowHead(FlowPath<V> p){return domain.allow(nesting,false);}
            public void limit(FlowPath<V> p){p.abort();domain.diagnostic(site,"반복 상태 고정점 탐색 상한");}
            public boolean equivalent(FlowPath<V> a,FlowPath<V> b){return FlowPath.equivalent(a,b);}
            public FlowPath<V> snapshot(FlowPath<V> p){return p.fork("");}
            private Boolean fixed(FlowPath<V> p){return loop.element!=null?null:loop.condition==null?Boolean.TRUE:domain.fixed(loop.condition,p);}
            public boolean unresolvedCycle(FlowPath<V> p){return Boolean.TRUE.equals(fixed(p))||!pure||domain.completeLoopProof()&&counter==null;}
            public void cycle(FlowPath<V> p){p.abort();if(!reportedCycle){domain.diagnostic(site,"반복 종료 경로 미해결");reportedCycle=true;}}
            public FlowPath<V> first(FlowPath<V> p){return p.fork(label+" FIRST");}
            public FlowPath<V> exact(FlowPath<V> p,int i){long n=(long)counter.start+(long)i*counter.step;p.numbers.put(counter.name,new IntegralRange(n,n));return p.fork(label+" #"+(i+1));}
            public List<ControlFlowExecutor.Choice<FlowPath<V>>> choose(FlowPath<V> p){
                List<ControlFlowExecutor.Choice<FlowPath<V>>> out=new ArrayList<>();
                if(!pure){for(ConditionPath<FlowPath<V>> c:domain.conditions(loop.condition,p,0,label))out.add(new ControlFlowExecutor.Choice<>(c.path,c.truth));}
                else{
                    Boolean known=fixed(p);
                    if(!Boolean.TRUE.equals(known))out.add(new ControlFlowExecutor.Choice<>(chooseLoopPath(p,false),false));
                    if(!Boolean.FALSE.equals(known))out.add(new ControlFlowExecutor.Choice<>(chooseLoopPath(p,true),true));
                }
                return out;
            }
            private FlowPath<V> chooseLoopPath(FlowPath<V> path,boolean truth){
                String branch=label+(truth?" TRUE":" FALSE");
                if(loop.condition==null)return path.fork(branch);
                if(counter==null||counter.boundName==null)return domain.restrict(path,loop.condition,truth,branch);
                FlowPath<V> next=path.fork(branch);
                IntegralRange index=next.numbers.get(counter.name),bound=next.numbers.get(counter.boundName);
                if(bound==null)bound=IntegralRange.bounds(next.receivers.get(counter.boundName));
                if(index==null||bound==null)return domain.restrict(path,loop.condition,truth,branch);
                // 독립적으로 검증한 증가 카운터에는 i < bound의 두 종료 범위를 적용한다.
                IntegralRange narrowedIndex=truth?index.constrain(Tree.Kind.LESS_THAN,bound.upper,true):
                        index.constrain(Tree.Kind.GREATER_THAN_EQUAL,bound.lower,true);
                IntegralRange narrowedBound=truth?bound.constrain(Tree.Kind.GREATER_THAN,index.lower,true):
                        bound.constrain(Tree.Kind.LESS_THAN_EQUAL,index.upper,true);
                if(narrowedIndex==null||narrowedBound==null)next.impossible=true;
                else {
                    next.numbers.put(counter.name,narrowedIndex);
                    next.numbers.put(counter.boundName,narrowedBound);
                }
                return next;
            }
            public boolean prepareBody(FlowPath<V> p){
                if(!p.feasible())return false;if(exactCount>=0)return true;
                if(!reportedApproximation&&(loop.element!=null||counter!=null||loop.condition!=null&&!domain.stableFormula(loop.condition))){domain.diagnostic(site,"동적 반복의 원천·종료 조건 추상화");reportedApproximation=true;}
                if(counter!=null){IntegralRange current=p.numbers.get(counter.name);long lo=current==null?counter.start:current.lower,hi=Math.min(current==null?Integer.MAX_VALUE:current.upper,counter.lastBody());if(lo>hi)return false;p.numbers.put(counter.name,new IntegralRange(lo,hi));}
                if(loop.element!=null){String name=loop.element.getName();p.rebind(name);p.locals.add(name);p.referenceFacts.remove(name);p.values.remove(name);p.numbers.remove(name);p.floating.remove(name);p.exceptions.remove(name);p.boxes.remove(name);p.runtimeTypes.remove(name);p.booleans.remove(name);domain.bindElement(loop.element,p.values.get(captured),p,site);}
                return true;
            }
            public List<FlowPath<V>> body(FlowPath<V> p){return MethodExecutionEngine.this.body(loop.body,p,nesting);}
            public List<FlowPath<V>> update(FlowPath<V> p,boolean exact){
                if(loop.element!=null){String name=loop.element.getName();p.rebind(name);p.referenceFacts.remove(name);p.values.remove(name);p.receivers.remove(name);p.numbers.remove(name);p.floating.remove(name);p.exceptions.remove(name);p.boxes.remove(name);p.runtimeTypes.remove(name);p.booleans.remove(name);p.locals.remove(name);}
                List<FlowPath<V>> updated=run(loop.updates,Collections.singletonList(p),nesting);
                if(!exact&&counter!=null)for(FlowPath<V> next:updated)if(!next.terminal()){long lo=(long)counter.start+1,hi=counter.lastBody()+1;if(lo<=hi)next.numbers.put(counter.name,new IntegralRange(lo,hi));}
                return updated;
            }
        });
    }
}
