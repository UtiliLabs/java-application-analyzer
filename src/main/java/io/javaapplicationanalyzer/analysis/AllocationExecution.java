package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.BranchValue;
import java.util.*;

/** Constructor, delegation and instance-initializer scheduling over one allocation.
 * Ordinary statements and operands are executed by the common engines, not by
 * an allocation-specific expression interpreter. */
final class AllocationExecution<V> {
    interface Domain<V> {
        Map<String,String> declaredTypes(Type owner,MethodTree method);
        MethodShape shape(MethodTree method);
        List<FlowPath<V>> body(ObjectLayoutIndex.Layout layout,MethodTree method,List<? extends StatementTree> statements,FlowPath<V> frame);
        ConstructorResolver.Selection select(ObjectLayoutIndex.Layout layout,ObjectLayoutIndex.Layout caller,MethodTree method,List<? extends ExpressionTree> operands,List<Tree> typeArguments,FlowPath<V> input);
        List<BranchValue<FlowPath<V>,V>> operand(ObjectLayoutIndex.Layout layout,MethodTree method,ExpressionTree site,String target,FlowPath<V> input);
        EvaluatedValue<V> pack(ObjectLayoutIndex.Layout layout,String array,List<EvaluatedValue<V>> tail,FlowPath<V> input);
        MethodTree initializer(ObjectLayoutIndex.Layout layout);
        default long effectEpoch(){return 0;}
        default boolean incomplete(){return false;}
        default void observeConstructor(MethodTree ctor,List<FlowPath<V>> exits,boolean incomplete){}
        default void observeInitializer(ObjectLayoutIndex.Layout layout,List<FlowPath<V>> exits,boolean incomplete){}
        default void observeDelegation(MethodInvocationTree site,Tree declaration,List<FlowPath<V>> exits,boolean incomplete){}
        boolean component(ObjectLayoutIndex.Layout layout,MethodTree method,ObjectLayoutIndex.Slot slot,EvaluatedValue<V> value,V object,FlowPath<V> input);
        boolean allow(int depth,FlowPath<V> path);
        void unresolved(FlowPath<V> path);
    }
    private final InvocationResolver resolver;
    private final Domain<V> domain;
    AllocationExecution(InvocationResolver resolver,Domain<V> domain){
        this.resolver=Objects.requireNonNull(resolver);
        this.domain=Objects.requireNonNull(domain);
    }
    private List<FlowPath<V>> stop(FlowPath<V> input){domain.unresolved(input);input.abort();return Collections.singletonList(input);}
    static MethodInvocationTree delegation(MethodTree method){
        if(method==null||method.getBody()==null||method.getBody().getStatements().isEmpty())return null;
        StatementTree first=method.getBody().getStatements().get(0);
        if(!(first instanceof ExpressionStatementTree))return null;
        ExpressionTree expression=((ExpressionStatementTree)first).getExpression();if(!(expression instanceof MethodInvocationTree))return null;
        MethodInvocationTree call=(MethodInvocationTree)expression;String name=call.getMethodSelect().toString();return "this".equals(name)||"super".equals(name)?call:null;
    }
    List<FlowPath<V>> execute(ObjectLayoutIndex.Layout layout,ConstructorResolver.Selection selection,
                             List<? extends ExpressionTree> sites,List<EvaluatedValue<V>> args,V object,FlowPath<V> caller){
        // 할당 identity는 생성자나 초기화 블록을 실행하기 전에 Java 기본값으로 등록한다.
        Map<String,ValueFacts> defaults=new LinkedHashMap<>();
        for(ObjectLayoutIndex.Slot slot:layout.storage.values()){
            String type=resolver.scalarDeclaration(slot.owner,slot.type);
            if(type==null||type.startsWith("<"))return stop(caller);
            defaults.put(slot.key,AllocationTransfer.defaultValue(type));
        }
        if(!caller.values.register(object,defaults))return stop(caller);
        return construct(layout,selection,sites,args,object,caller,Collections.newSetFromMap(new IdentityHashMap<MethodTree,Boolean>()),0);
    }

    private static final class Frame<V> {
        final FlowPath<V> path;
        final CallInputFacts inputs;
        Frame(FlowPath<V> path,CallInputFacts inputs){this.path=path;this.inputs=inputs;}
    }

    /** 위임·초기화 프레임은 같은 Heap을 보며 선언별 지역 슬롯만 새로 바인딩한다. */
    private Frame<V> frame(ObjectLayoutIndex.Layout layout,MethodTree method,V object,
                             List<EvaluatedValue<V>> packets,FlowPath<V> caller,Map<String,String> bindings){
        List<? extends VariableTree> parameters=method.getParameters();
        if(parameters.size()!=packets.size())return null;
        FlowPath<V> local=new FlowPath<>(caller.valueDomain,caller.values.emptyScope(),domain.declaredTypes(layout.owner,method),caller.condition);
        for(ObjectLayoutIndex.Slot slot:layout.fields.values()){
            local.receivers.put(slot.name,slot.type);
            local.receivers.put("this."+slot.name,slot.type);
        }
        local.values.put("this",object);
        Set<String> bound=new HashSet<>();
        List<V> origins=new ArrayList<>(packets.size());
        List<ValueFacts> facts=new ArrayList<>(packets.size());
        for(int i=0;i<parameters.size();i++){
            VariableTree parameter=parameters.get(i);
            String type=parameter.getType()==null?null:resolver.resolveType(layout.owner,parameter.getType().toString(),bindings);
            if(type==null)return null;
            String name=parameter.getName();
            local.receivers.put(name,type);
            EvaluatedValue<V> packet=packets.get(i);
            if(packet.origin!=null){local.values.put(name,packet.origin);bound.add(name);}
            origins.add(packet.origin);
            facts.add(packet.facts);
        }
        MethodShape plan=domain.shape(method);
        CallInputFacts inputs=CallInputFacts.capture(parameters,origins,facts,bound,plan.stableFlags,
                type->resolver.scalarDeclaration(layout.owner,TypeEnvironment.substitute(type,bindings)));
        local.initializeFrame(method,plan,bindings,inputs,layout.concrete,caller);
        return new Frame<>(local,inputs);
    }

    private List<FlowPath<V>> construct(ObjectLayoutIndex.Layout layout,ConstructorResolver.Selection selection,
                                        List<? extends ExpressionTree> arguments,List<EvaluatedValue<V>> evaluated,
                                        V object,FlowPath<V> caller,Set<MethodTree> active,int depth){
        if(caller.terminal())return Collections.singletonList(caller);
        MethodTree ctor=selection==null?null:selection.method;
        long epoch=domain.effectEpoch();
        if(!domain.allow(depth,caller)||selection==null||selection.kind==ConstructorResolver.Kind.UNRESOLVED){List<FlowPath<V>> exits=stop(caller);if(ctor!=null)domain.observeConstructor(ctor,exits,true);return exits;}
        if(ctor!=null&&(ctor.getBody()==null||!active.add(ctor))){List<FlowPath<V>> exits=stop(caller);domain.observeConstructor(ctor,exits,true);return exits;}
        try{
            int arity=ctor==null?layout.components.size():ctor.getParameters().size();
            List<EvaluatedValue<V>> args=selection.binding.bind(evaluated,arity,(array,tail)->domain.pack(layout,array,tail,caller));
            if(args==null)return stop(caller);
            MethodTree frameMethod=ctor==null?domain.initializer(layout):ctor;
            Frame<V> invocation=frame(layout,frameMethod,object,ctor==null?Collections.emptyList():args,caller,selection.types);
            if(invocation==null){List<FlowPath<V>> exits=stop(caller);if(ctor!=null)domain.observeConstructor(ctor,exits,true);return exits;}
            FlowPath<V> frame=invocation.path;
            MethodInvocationTree delegate=delegation(ctor);boolean same=delegate!=null&&"this".equals(delegate.getMethodSelect().toString());
            List<FlowPath<V>> paths;long delegateEpoch=domain.effectEpoch();Tree delegateDeclaration=null;
            if(same||layout.parent!=null){
                ObjectLayoutIndex.Layout target=same?layout:layout.parent;
                List<? extends ExpressionTree> sites=delegate==null?Collections.emptyList():delegate.getArguments();
                ConstructorResolver.Selection chosen=domain.select(target,layout,frameMethod,sites,delegate==null?Collections.emptyList():delegate.getTypeArguments(),frame);
                if(chosen==null||chosen.kind==ConstructorResolver.Kind.UNRESOLVED)paths=stop(frame);
                else {
                    delegateDeclaration=chosen.declaration();
                    paths=delegate(target,layout,frameMethod,chosen,sites,object,frame,active,depth+1);
                }
            }else if(delegate!=null&&(!delegate.getArguments().isEmpty()||!delegate.getTypeArguments().isEmpty()))paths=stop(frame);
            else paths=Collections.singletonList(frame);
            if(delegate!=null)domain.observeDelegation(delegate,delegateDeclaration,paths,domain.incomplete()||domain.effectEpoch()!=delegateEpoch);
            List<FlowPath<V>> initialized=new ArrayList<>();
            for(FlowPath<V> path:paths){
                if(path.terminal()||same){initialized.add(path);continue;}
                MethodTree init=domain.initializer(layout);
                if(init.getBody().getStatements().isEmpty()){initialized.add(path);continue;}
                long initEpoch=domain.effectEpoch();
                Frame<V> local=frame(layout,init,object,Collections.emptyList(),path,layout.typeBindings);
                if(local==null){List<FlowPath<V>> failed=stop(path);domain.observeInitializer(layout,failed,true);initialized.addAll(failed);continue;}
                List<FlowPath<V>> initExits=domain.body(layout,init,init.getBody().getStatements(),local.path);
                domain.observeInitializer(layout,initExits,domain.incomplete()||domain.effectEpoch()!=initEpoch);
                initialized.addAll(path.resumeFrames(initExits));
            }
            List<FlowPath<V>> exits=new ArrayList<>();
            for(FlowPath<V> path:initialized){
                if(path.terminal()){exits.add(path);continue;}
                if(ctor==null){
                    if(args.size()!=layout.components.size()){exits.addAll(stop(path));continue;}
                    boolean ok=true;for(int i=0;i<args.size();i++)ok&=domain.component(layout,frameMethod,layout.components.get(i),args.get(i),object,path);
                    if(!ok)exits.addAll(stop(path));else exits.add(path);
                }else{
                    List<? extends StatementTree> statements=ctor.getBody().getStatements();
                    for(FlowPath<V> exit:domain.body(layout,ctor,statements.subList(delegate==null?0:1,statements.size()),path)){
                        if(exit.returned())exit.completion=FlowCompletion.normal();
                        if(!exit.terminal()&&ctor.isCompactConstructor())for(ObjectLayoutIndex.Slot slot:layout.components){
                            EvaluatedValue<V> value=exit.readBinding(slot.name);
                            if(!domain.component(layout,ctor,slot,value,object,exit)){domain.unresolved(exit);exit.abort();break;}
                        }
                        exits.add(exit);
                    }
                }
            }
            if(ctor!=null)domain.observeConstructor(ctor,exits,domain.incomplete()||domain.effectEpoch()!=epoch);
            return resume(caller,selection,invocation.inputs,arguments,evaluated,exits);
        }finally{if(ctor!=null)active.remove(ctor);}
    }

    /** 생성자 종료의 조건을 평가 당시의 인자에 연결한다. 재대입된 바인딩에는 이전 조건을 적용하지 않는다. */
    private List<FlowPath<V>> resume(FlowPath<V> caller,ConstructorResolver.Selection selection,CallInputFacts inputs,
                                    List<? extends ExpressionTree> sites,List<EvaluatedValue<V>> evaluated,List<FlowPath<V>> exits){
        MethodTree method=selection.method;
        if(method==null||exits.stream().filter(FlowPath::feasible).limit(2).count()<2)return caller.resumeFrames(exits);
        List<ArgumentBinding> bindings=new ArrayList<>(evaluated.size());
        for(EvaluatedValue<V> value:evaluated)bindings.add(value.argumentBinding);
        int direct=method.getParameters().size()-(selection.binding.expanded()?1:0);
        boolean[] stable=ArgumentBinding.projectable(sites,bindings,caller,direct);
        List<FlowPath<V>> restored=new ArrayList<>(exits.size());
        for(FlowPath<V> exit:exits){
            InputGuard guard=InputGuard.capture(method.getParameters(),exit,inputs);
            FlowPath<V> next=caller.resumeFrame(exit,false);
            if(guard==InputGuard.EMPTY||!guard.project(next,sites,stable))next=caller.resumeFrame(exit,true);
            restored.add(next);
        }
        return restored;
    }
    private static final class Operands<V>{final FlowPath<V> path;final List<EvaluatedValue<V>> values;Operands(FlowPath<V> path,List<EvaluatedValue<V>> values){this.path=path;this.values=values;}}
    private List<FlowPath<V>> delegate(ObjectLayoutIndex.Layout target,ObjectLayoutIndex.Layout caller,MethodTree method,ConstructorResolver.Selection chosen,List<? extends ExpressionTree> sites,V object,FlowPath<V> frame,Set<MethodTree> active,int depth){
        List<Operands<V>> paths=Collections.singletonList(new Operands<>(frame,Collections.emptyList()));
        for(int i=0;i<sites.size();i++){
            List<Operands<V>> next=new ArrayList<>();
            for(Operands<V> prefix:paths){if(prefix.path.terminal()){next.add(prefix);continue;}
                for(BranchValue<FlowPath<V>,V> value:domain.operand(caller,method,sites.get(i),chosen.binding.operandTypes.get(i),prefix.path)){
                    List<EvaluatedValue<V>> args=new ArrayList<>(prefix.values);
                    ArgumentBinding binding=ArgumentBinding.capture(value.path,sites.get(i));
                    args.add(new EvaluatedValue<>(value.origin,value.facts).withArgumentBinding(binding));
                    next.add(new Operands<>(value.path,args));
                }
            }paths=next;
        }
        List<FlowPath<V>> exits=new ArrayList<>();
        for(Operands<V> path:paths){if(path.path.terminal()){exits.add(path.path);continue;}
            exits.addAll(construct(target,chosen,sites,path.values,object,path.path,active,depth));
        }return exits;
    }
}
