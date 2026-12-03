package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.model.AnalysisCoverage;
import io.javaapplicationanalyzer.analysis.MethodExecutionEngine.Evidence;
import java.util.*;

/** Run-owned independent executable census. A bounded execution is not a proof
 * of all runtime contexts. An unresolved visit dominates later bounded visits. */
final class FlowCoverage {
    private final Map<Tree,Evidence> executable=new IdentityHashMap<>();
    private final Map<ClassTree,Object> instanceKeys=new IdentityHashMap<>(),staticKeys=new IdentityHashMap<>();
    private final Map<Object,Evidence> initialization=new IdentityHashMap<>();
    private final Set<Object> observed=Collections.newSetFromMap(new IdentityHashMap<Object,Boolean>());
    private Evidence enumeration=Evidence.PROVEN,producer=Evidence.PROVEN;
    void reset(){executable.clear();initialization.clear();instanceKeys.clear();staticKeys.clear();observed.clear();enumeration=Evidence.PROVEN;producer=Evidence.PROVEN;}
    /** Parse-tree census runs before any index or execution producer. */
    void enumerate(Tree node){
        if(node instanceof MethodTree&&((MethodTree)node).getBody()!=null||node instanceof LambdaExpressionTree)
            executable.putIfAbsent(node,node instanceof LambdaExpressionTree?Evidence.UNSUPPORTED:Evidence.UNVISITED);
        if(node instanceof ClassTree){
            ClassTree type=(ClassTree)node;
            for(Tree member:type.getMembers()){
                boolean isStatic;
                if(member instanceof BlockTree)isStatic=((BlockTree)member).isStatic();
                else if(member instanceof VariableTree&&((VariableTree)member).getInitializer()!=null&&!((VariableTree)member).isRecordComponent())
                    isStatic=((VariableTree)member).getModifiers().getFlags().contains(Modifier.STATIC)||type.getKind()==Tree.Kind.INTERFACE||type.getKind()==Tree.Kind.ANNOTATION_TYPE;
                else continue;
                Object key=(isStatic?staticKeys:instanceKeys).computeIfAbsent(type,k->new Object());
                initialization.putIfAbsent(key,Evidence.UNVISITED);
            }
        }
    }
    /** Reconcile the independent denominator with indexed methods. Omitted local,
     * anonymous or deferred bodies remain visible as unresolved census entries. */
    void reconcile(List<JavaDeclarationIndex.Type> types){
        Set<MethodTree> indexed=Collections.newSetFromMap(new IdentityHashMap<MethodTree,Boolean>());
        for(JavaDeclarationIndex.Type type:types)for(MethodTree method:type.methods)if(method.getBody()!=null){
            if(!indexed.add(method)||!executable.containsKey(method))producerFailure();
        }
    }
    void incomplete(Evidence reason){enumeration=Evidence.merge(enumeration,reason);}
    boolean hasInstanceInitializer(ClassTree type){return instanceKeys.containsKey(type);}
    private void producerFailure(){producer=Evidence.merge(producer,Evidence.UNRESOLVED);}
    void observe(MethodTree method,Evidence evidence){
        if(update(method,evidence)&&evidence!=Evidence.UNVISITED)observed.add(method);
    }
    /** 실행 밖에서 확인한 스코프·자료 한도도 남기며 종료 근거로 세지 않는다. */
    void unavailable(MethodTree method,Evidence reason){update(method,reason);}
    private boolean update(MethodTree method,Evidence evidence){
        if(executable.computeIfPresent(method,(key,prior)->Evidence.merge(prior,evidence))!=null)return true;
        producerFailure();
        return false;
    }
    void observeInitializer(ClassTree owner,Evidence evidence){
        Object key=instanceKeys.get(owner);
        if(key==null){producerFailure();return;}
        initialization.computeIfPresent(key,(identity,prior)->Evidence.merge(prior,evidence));
        if(evidence!=Evidence.UNVISITED)observed.add(key);
    }
    void certifyInitializer(ClassTree owner,boolean staticInitializer){
        Object key=(staticInitializer?staticKeys:instanceKeys).get(owner);
        if(key==null)return;
        if(staticInitializer){initialization.merge(key,Evidence.PROVEN,Evidence::merge);observed.add(key);}
        else if(observed.contains(key)&&initialization.get(key)==Evidence.BOUNDED)
            initialization.put(key,Evidence.PROVEN);
    }
    void unsupportedStaticInitializer(ClassTree owner){
        Object key=staticKeys.get(owner);
        if(key!=null)initialization.merge(key,Evidence.UNSUPPORTED,Evidence::merge);
    }
    boolean initializersResolved(ClassTree owner){
        return resolvedInitializer(staticKeys.get(owner))&&resolvedInitializer(instanceKeys.get(owner));
    }
    private boolean resolvedInitializer(Object key){return key==null||initialization.get(key)==Evidence.PROVEN;}
    void unavailableInitializer(ClassTree owner,Evidence reason){
        Object key=instanceKeys.get(owner);
        if(key==null){producerFailure();return;}
        initialization.computeIfPresent(key,(identity,prior)->Evidence.merge(prior,reason));
    }
    boolean certified(MethodTree method){return executable.get(method)==Evidence.PROVEN;}
    boolean boundedExit(MethodTree method){
        Evidence evidence=executable.get(method);
        return observed.contains(method)&&(evidence==Evidence.BOUNDED||evidence==Evidence.PROVEN);
    }
    /** 폐쇄 범위 확인의 이번 실행이 보인 종료만 해당 본문의 증명으로 인정한다. */
    boolean reconcileNoExternalFlow(MethodTree method,Evidence direct){
        if(!observed.contains(method)||direct!=Evidence.BOUNDED&&direct!=Evidence.PROVEN)return false;
        return update(method,Evidence.PROVEN)&&certified(method);
    }
    AnalysisCoverage.Entry snapshot(boolean inputComplete){
        long unresolved=0,certified=0;
        int total=executable.size()+initialization.size();
        Evidence reason=Evidence.merge(enumeration,producer);
        for(Collection<Evidence> states:Arrays.asList(executable.values(),initialization.values())){
            for(Evidence state:states){
                if(state==Evidence.PROVEN)certified++;
                else if(state!=Evidence.BOUNDED)unresolved++;
                reason=Evidence.merge(reason,state);
            }
        }
        boolean known=inputComplete&&!enumeration.unresolved();
        String detail=reason.unresolved()?"FLOW_"+reason.name():!known?"FLOW_DECLARATION_ENUMERATION_INCOMPLETE"
                :total==0?"NO_DECLARED_TARGETS":certified==total?"EXECUTABLE_DECLARATIONS_AND_EXITS_RECONCILED"
                :unresolved>0?"FLOW_DECLARATIONS_UNVISITED":"BOUNDED_BODY_VISITS_NOT_ALL_RUNTIME_CONTEXTS";
        return new AnalysisCoverage.Entry(AnalysisCoverage.Stage.FLOW,
                !known||producer.unresolved()||unresolved>0?AnalysisCoverage.State.PARTIAL:certified==total?AnalysisCoverage.State.COMPLETE:AnalysisCoverage.State.NOT_PROVEN,
                known?(long)total:null,observed.size(),unresolved,"executableDeclarations",detail);
    }
}
