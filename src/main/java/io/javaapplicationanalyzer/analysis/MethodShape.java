package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

import java.util.*;
import java.util.function.BiFunction;

/** 기존 구조 순번 계약과 메서드 지역 선언 경계를 한 번 계산해 모든 분석기가 재사용한다. */
final class MethodShape {
    private final Map<Tree,Integer> nodes=new IdentityHashMap<>(),calls=new IdentityHashMap<>(),sites=new IdentityHashMap<>();
    private final Map<Tree,Tree> enclosing=new IdentityHashMap<>();
    final MethodControlPlan control=new MethodControlPlan();
    final CallEffects.Shape effect;
    final boolean replayable,receiverRequired,closedInputs;
    final Set<String> stableInputs, stableFlags, branchFlags;
    private final Map<String,ValueFacts> constants;
    private final BiFunction<ExpressionTree,Map<String,String>,String> declaredType;
    MethodShape(MethodTree method){
        this(method,Collections.emptyMap(),(member,locals)->null);
    }
    MethodShape(MethodTree method,Map<String,ValueFacts> constants,
            BiFunction<ExpressionTree,Map<String,String>,String> declaredType){
        this.constants=constants;
        this.declaredType=declaredType;
        final boolean[] explicitReceiver={false};
        Set<String> unchanged=new HashSet<>();for(VariableTree parameter:method.getParameters())unchanged.add(parameter.getName());
        new TreeScanner<Void,Void>(){
            int callCount,nodeCount,classDepth,lambdaDepth;
            Tree parent;
            final Map<Tree.Kind,Integer> siteCounts=new EnumMap<>(Tree.Kind.class);
            @Override public Void scan(Tree node,Void unused){
                if(node!=null&&classDepth==0)sites.put(node,siteCounts.merge(node.getKind(),1,Integer::sum));
                boolean region=node!=null&&classDepth==0&&lambdaDepth==0&&control.enter(node);
                Tree previous=parent;
                if(node!=null&&parent!=null&&classDepth==0&&lambdaDepth==0)enclosing.put(node,parent);
                parent=node;
                try{return super.scan(node,unused);}finally{parent=previous;control.exit(node,region);}
            }
            @Override public Void visitVariable(VariableTree n,Void unused){unchanged.remove(n.getName());return super.visitVariable(n,unused);}
            @Override public Void visitAssignment(AssignmentTree n,Void unused){unchanged.remove(PathValueSemantics.unwrap(n.getVariable()).toString());return super.visitAssignment(n,unused);}
            @Override public Void visitCompoundAssignment(CompoundAssignmentTree n,Void unused){unchanged.remove(PathValueSemantics.unwrap(n.getVariable()).toString());return super.visitCompoundAssignment(n,unused);}
            @Override public Void visitUnary(UnaryTree n,Void unused){if(IntegralSemantics.step(n.getKind())!=null)unchanged.remove(PathValueSemantics.unwrap(n.getExpression()).toString());return super.visitUnary(n,unused);}
            @Override public Void visitIdentifier(IdentifierTree n,Void unused){if(classDepth==0&&lambdaDepth==0&&"this".equals(n.getName()))explicitReceiver[0]=true;return super.visitIdentifier(n,unused);}
            @Override public Void visitClass(ClassTree n,Void unused){classDepth++;try{return super.visitClass(n,unused);}finally{classDepth--;}}
            @Override public Void visitLambdaExpression(LambdaExpressionTree n,Void unused){lambdaDepth++;try{return super.visitLambdaExpression(n,unused);}finally{lambdaDepth--;}}
            @Override public Void visitMethodInvocation(MethodInvocationTree n,Void unused){calls.put(n,++callCount);if(classDepth==0)nodes.put(n,++nodeCount);return super.visitMethodInvocation(n,unused);}
            @Override public Void visitNewClass(NewClassTree n,Void unused){if(classDepth==0)nodes.put(n,++nodeCount);return super.visitNewClass(n,unused);}
        }.scan(method.getBody(),null);
        stableInputs=Collections.unmodifiableSet(unchanged);
        Set<String> flags=new LinkedHashSet<>();
        for(VariableTree parameter:method.getParameters())if(parameter.getType()!=null&&"boolean".equals(parameter.getType().toString())&&stableInputs.contains(parameter.getName()))flags.add(parameter.getName());
        stableFlags=Collections.unmodifiableSet(flags);
        Set<String> branches=new LinkedHashSet<>();
        if(!flags.isEmpty()&&method.getBody()!=null)new TreeScanner<Void,Void>(){
            private void add(ExpressionTree expression){Set<String> names=new HashSet<>();if(BooleanSemantics.booleanFormula(expression,flags,names,0))branches.addAll(names);}
            @Override public Void visitIf(IfTree n,Void v){add(n.getCondition());return super.visitIf(n,v);}
            @Override public Void visitWhileLoop(WhileLoopTree n,Void v){add(n.getCondition());return super.visitWhileLoop(n,v);}
            @Override public Void visitDoWhileLoop(DoWhileLoopTree n,Void v){add(n.getCondition());return super.visitDoWhileLoop(n,v);}
            @Override public Void scan(Tree n,Void v){if(n instanceof ForLoopTree&&((ForLoopTree)n).getCondition()!=null)add(((ForLoopTree)n).getCondition());return super.scan(n,v);}
            @Override public Void visitConditionalExpression(ConditionalExpressionTree n,Void v){add(n.getCondition());return super.visitConditionalExpression(n,v);}
            @Override public Void visitLambdaExpression(LambdaExpressionTree n,Void v){return null;}
            @Override public Void visitClass(ClassTree n,Void v){return null;}
        }.scan(method.getBody(),null);
        branchFlags=Collections.unmodifiableSet(branches);
        receiverRequired=explicitReceiver[0];
        effect=effect(method,Collections.emptyMap());
        replayable=effect!=CallEffects.Shape.UNKNOWN&&method.getBody()!=null&&CacheableTransfer.body(method.getBody());
        closedInputs=replayable&&effect==CallEffects.Shape.READ_ONLY&&method.getParameters().isEmpty()
                &&method.getTypeParameters().isEmpty()&&method.getModifiers().getFlags().contains(Modifier.STATIC);
    }
    CallEffects.Shape effect(MethodTree method,Map<String,String> fields){
        return ReadOnlyBody.effect(method,control,fields,constants,declaredType);
    }
    /** Target contexts of poly invocations; never use a cast or an overloaded
     * outer call as an assignment context. Conditional arms inherit the target. */
    Tree assignmentContext(ExpressionTree expression){
        Tree child=expression;
        for(int i=0;i<32;i++){
            Tree parent=enclosing.get(child);
            if(parent instanceof ParenthesizedTree&&((ParenthesizedTree)parent).getExpression()==child){child=parent;continue;}
            if(parent instanceof ConditionalExpressionTree){ConditionalExpressionTree c=(ConditionalExpressionTree)parent;if(c.getTrueExpression()==child||c.getFalseExpression()==child){child=parent;continue;}}
            if(parent instanceof VariableTree&&((VariableTree)parent).getInitializer()==child)return parent;
            if(parent instanceof AssignmentTree&&((AssignmentTree)parent).getExpression()==child)return parent;
            if(parent instanceof ReturnTree&&((ReturnTree)parent).getExpression()==child)return parent;
            return null;
        }
        return null;
    }
    /** An invocation nested in a conditional/parenthesized argument inherits
     * the selected outer formal only after the outer call has been resolved. */
    static final class ArgumentContext {
        final ExpressionTree call;final int index;
        ArgumentContext(ExpressionTree call,int index){this.call=call;this.index=index;}
    }
    ArgumentContext argumentContext(ExpressionTree expression){
        Tree child=expression;
        for(int i=0;i<32;i++){
            Tree parent=enclosing.get(child);
            if(parent instanceof ParenthesizedTree&&((ParenthesizedTree)parent).getExpression()==child){child=parent;continue;}
            if(parent instanceof ConditionalExpressionTree){ConditionalExpressionTree c=(ConditionalExpressionTree)parent;if(c.getTrueExpression()==child||c.getFalseExpression()==child){child=parent;continue;}}
            List<? extends ExpressionTree> args=parent instanceof MethodInvocationTree?((MethodInvocationTree)parent).getArguments():
                    parent instanceof NewClassTree?((NewClassTree)parent).getArguments():Collections.emptyList();
            for(int n=0;n<args.size();n++)if(args.get(n)==child)return new ArgumentContext((ExpressionTree)parent,n);
            return null;
        }
        return null;
    }

    /** 결과식에만 바깥 switch의 목표 타입을 전달한다. 선택자와 arm 내부의 다른 식은 제외한다. */
    SwitchExpressionTree enclosingValueSwitch(ExpressionTree expression){
        Tree child=expression;
        for(int i=0;i<32;i++){
            Tree parent=enclosing.get(child);
            if(parent instanceof ParenthesizedTree){child=parent;continue;}
            if(parent instanceof ConditionalExpressionTree){
                ConditionalExpressionTree choice=(ConditionalExpressionTree)parent;
                if(choice.getTrueExpression()==child||choice.getFalseExpression()==child){child=parent;continue;}
            }
            if(parent instanceof CaseTree&&((CaseTree)parent).getBody()==child){
                Tree owner=enclosing.get(parent);
                return owner instanceof SwitchExpressionTree?(SwitchExpressionTree)owner:null;
            }
            if(parent instanceof YieldTree){
                for(int j=i;parent!=null&&j<64;j++,parent=enclosing.get(parent))
                    if(parent instanceof SwitchExpressionTree)return (SwitchExpressionTree)parent;
            }
            return null;
        }
        return null;
    }
    LoopPlan loop(StatementTree statement){return control.loop(statement);}
    int nodeOrdinal(Tree tree){return nodes.getOrDefault(tree,0);}
    int callOrdinal(Tree tree){return calls.getOrDefault(tree,0);}
    String siteOrdinal(Tree tree){int node=nodeOrdinal(tree);if(node!=0)return "NODE:"+node;Integer index=sites.get(tree);if(index==null)throw new IllegalArgumentException("rule site outside method");return tree.getKind().name()+":"+index;}
}
