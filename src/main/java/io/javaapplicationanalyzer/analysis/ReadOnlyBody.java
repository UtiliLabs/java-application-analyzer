package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
import java.util.function.BiFunction;

/** 제한된 메서드의 읽기 전용 또는 추적 가능한 쓰기 형태를 분류한다.
 * TRACKED_WRITE는 실제 정상 종료 경로의 최종 슬롯 상태가 일치할 때만 호출자에 적용한다.
 * 생성은 실제 할당 및 효과가 확인된 경우에만 추적하고, 해석되지 않은 호출과 미지원 예외·반복은 UNKNOWN으로 남긴다. */
final class ReadOnlyBody {
    private static final class Shape {
        final MethodControlPlan control;
        final Map<String,String> fields;
        final Map<String,ValueFacts> constants;
        final BiFunction<ExpressionTree,Map<String,String>,String> declaredType;
        boolean writes;
        Shape(MethodControlPlan control,Map<String,String> fields,Map<String,ValueFacts> constants,
                BiFunction<ExpressionTree,Map<String,String>,String> declaredType){
            this.control=control;
            this.fields=fields;
            this.constants=constants;
            this.declaredType=declaredType;
        }
        String type(Map<String,String> locals,String name){
            if(locals.containsKey(name))return locals.get(name);
            if(fields.containsKey(name))return fields.get(name);
            return FieldConstants.type(constants.get(name));
        }
        boolean field(Map<String,String> locals,String name){return !locals.containsKey(name)&&fields.containsKey(name);}
    }
    private ReadOnlyBody() {}
    private static String type(VariableTree v){return v.getType()==null?"<unresolved>":v.getType().toString();}

    static CallEffects.Shape effect(MethodTree method,MethodControlPlan control,Map<String,String> fields,
            Map<String,ValueFacts> constants,BiFunction<ExpressionTree,Map<String,String>,String> declaredType){
        if (method.getBody() == null || method.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.SYNCHRONIZED)) return CallEffects.Shape.UNKNOWN;
        Map<String,String> names = new HashMap<>();
        if(!method.getModifiers().getFlags().contains(Modifier.STATIC))names.put("this","<receiver>");
        for (VariableTree parameter : method.getParameters()) names.put(parameter.getName().toString(),type(parameter));
        Shape shape = new Shape(control,method.getModifiers().getFlags().contains(Modifier.STATIC)?Collections.emptyMap():fields,constants,declaredType);
        if (!block(method.getBody(), names, 0, shape)) return CallEffects.Shape.UNKNOWN;
        return shape.writes ? CallEffects.Shape.TRACKED_WRITE : CallEffects.Shape.READ_ONLY;
    }

    private static boolean block(BlockTree block, Map<String,String> names, int depth, Shape shape) {
        if (depth > 16 || block.getStatements().size() > 128) return false;
        Map<String,String> local = new HashMap<>(names);
        for (StatementTree statement : block.getStatements()) {
            if (statement instanceof VariableTree) {
                VariableTree declaration = (VariableTree) statement;
                if ((declaration.getInitializer() != null && !expression(declaration.getInitializer(), local, depth + 1, shape)) || local.putIfAbsent(declaration.getName().toString(),type(declaration))!=null) return false;
            } else if (!statement(statement, local, depth + 1, shape)) return false;
        }
        return true;
    }

    private static boolean statement(StatementTree s, Map<String,String> names, int depth, Shape shape) {
        if (depth > 16) return false;
        if (s == null || s.getKind() == Tree.Kind.EMPTY_STATEMENT) return true;
        if (s instanceof ReturnTree) {
            ExpressionTree value = ((ReturnTree) s).getExpression();
            return value == null || expression(value, names, depth + 1, shape);
        }
        if (s instanceof ThrowTree) return expression(((ThrowTree)s).getExpression(),names,depth+1,shape);
        if(s instanceof AssertTree){AssertTree assertion=(AssertTree)s;return expression(assertion.getCondition(),names,depth+1,shape)&&(assertion.getDetail()==null||expression(assertion.getDetail(),names,depth+1,shape));}
        if (s instanceof BlockTree) return block((BlockTree) s, names, depth + 1, shape);
        if (s instanceof YieldTree) return expression(((YieldTree)s).getValue(), names, depth + 1, shape);
        if (s instanceof TryTree) {
            // Structural eligibility only; completion and heap proof belong to the common executor.
            TryTree region=(TryTree)s;
            if(shape.control.exceptionRegion(region)==null)return false;
            for(CatchTree handler:region.getCatches()){
                Map<String,String> caught=new HashMap<>(names);
                if(caught.putIfAbsent(handler.getParameter().getName(),type(handler.getParameter()))!=null
                        ||!block(handler.getBlock(),caught,depth+1,shape))return false;
            }
            Map<String,String> scoped=new HashMap<>(names);
            for(Tree resource:region.getResources()){
                if(resource instanceof VariableTree){
                    VariableTree declaration=(VariableTree)resource;
                    if(!expression(declaration.getInitializer(),scoped,depth+1,shape)||scoped.putIfAbsent(declaration.getName(),type(declaration))!=null)return false;
                }else if(!(resource instanceof ExpressionStatementTree)||!expression(((ExpressionStatementTree)resource).getExpression(),scoped,depth+1,shape))return false;
            }
            if(!region.getResources().isEmpty())shape.writes=true; // close 효과는 실행 경계에서 검증한다.
            return block(region.getBlock(),scoped,depth+1,shape)
                    && (region.getFinallyBlock()==null||block(region.getFinallyBlock(),names,depth+1,shape));
        }
        if(s instanceof SynchronizedTree){
            SynchronizedTree monitor=(SynchronizedTree)s;
            return expression(monitor.getExpression(),names,depth+1,shape)&&block(monitor.getBlock(),names,depth+1,shape);
        }
        if (s instanceof LabeledStatementTree) {
            return statement(((LabeledStatementTree)s).getStatement(),names,depth+1,shape);
        }
        if (s instanceof BreakTree) {
            // The compiled control plan binds the jump to its lexical identity;
            // unresolved/escaping jumps fail the normal-exit effect proof.
            return shape.control.jumpTarget(s)!=null;
        }
        if (s instanceof ContinueTree) return shape.control.jumpTarget(s)!=null;
        if (s instanceof ForLoopTree) {
            // Use the very same counter proof as the executor, not another syntax-based loop model.
            LoopPlan loop=shape.control.loop(s);
            if(loop==null||loop.counter==null||loop.counter.step!=1&&(loop.counter.count()<0||loop.counter.count()>16))return false;
            Map<String,String> scoped=new HashMap<>(names);
            if(scoped.putIfAbsent(loop.counter.name,"int")!=null)return false;
            return statement(loop.body,scoped,depth+1,shape);
        }
        if (s instanceof DoWhileLoopTree) {
            LoopPlan loop=shape.control.loop(s);
            // Exactly one body execution; general convergence is not a termination proof.
            return loop!=null&&constantFalse(loop.condition)&&statement(loop.body,names,depth+1,shape);
        }
        if (s instanceof SwitchTree) {
            SwitchTree selection=(SwitchTree)s;
            return shape.control.switchRegion(selection)!=null
                    && expression(selection.getExpression(),names,depth+1,shape)
                    && switchCases(selection.getCases(),names,depth+1,shape,false);
        }
        if (s instanceof IfTree) {
            IfTree branch = (IfTree) s;
            return expression(branch.getCondition(), names, depth + 1, shape)
                    && statement(branch.getThenStatement(), names, depth + 1, shape)
                    && statement(branch.getElseStatement(), names, depth + 1, shape);
        }
        if (s instanceof ExpressionStatementTree) {
            ExpressionTree e = ((ExpressionStatementTree)s).getExpression();
            if (e instanceof AssignmentTree) {
                AssignmentTree a = (AssignmentTree)e;
                if (!expression(a.getExpression(), names, depth + 1, shape)) return false;
                if (a.getVariable() instanceof IdentifierTree){
                    String name=a.getVariable().toString();
                    if(shape.field(names,name)){shape.writes=true;return true;}
                    return names.containsKey(name);
                }
                if ((a.getVariable() instanceof ArrayAccessTree || a.getVariable() instanceof MemberSelectTree)
                        && expression(a.getVariable(), names, depth + 1, shape)) { shape.writes = true; return true; }
            }
            if(e instanceof CompoundAssignmentTree||e instanceof UnaryTree&&IntegralSemantics.step(e.getKind())!=null)return update(e,names,depth+1,shape);
            // 반환을 버리는 호출·생성도 초기화 또는 본문에서 기존 Heap을 변경할 수 있다.
            if(e instanceof MethodInvocationTree||e instanceof NewClassTree)return expression(e,names,depth+1,shape);
        }
        return false;
    }

    /** Admit only case shapes that the common control plan can execute.
     * Normal-exit and heap agreement are still checked by CallEffects; this is
     * not a separate interpreter or a proof of selector resolution. */
    private static boolean switchCases(List<? extends CaseTree> cases,Map<String,String> names,int depth,Shape shape,boolean valueSwitch){
        if(depth>16)return false;
        for(CaseTree item:cases){
            if(item.getGuard()!=null||item.getExpressions().stream().anyMatch(label->!(label instanceof LiteralTree)))return false;
            if(item.getStatements()!=null){
                // Definite assignment across colon labels is not proved yet.
                for(StatementTree child:item.getStatements())if(child instanceof VariableTree||!statement(child,names,depth+1,shape))return false;
            }else if(valueSwitch&&item.getBody() instanceof ExpressionTree){
                if(!expression((ExpressionTree)item.getBody(),names,depth+1,shape))return false;
            }else if(!(item.getBody() instanceof StatementTree)||!statement((StatementTree)item.getBody(),names,depth+1,shape))return false;
        }
        return true;
    }

    private static boolean constantFalse(ExpressionTree expression){
        int depth=0;
        while(expression instanceof ParenthesizedTree&&depth++<24)expression=((ParenthesizedTree)expression).getExpression();
        return expression instanceof LiteralTree&&Boolean.FALSE.equals(((LiteralTree)expression).getValue());
    }

    /** Structural eligibility only: the common evaluator must prove target
     * primitive type, captured location, RHS and published slot effect. */
    private static boolean update(ExpressionTree e,Map<String,String> names,int depth,Shape shape){
        if(depth>24)return false;
        ExpressionTree target=IntegralSemantics.updateOperand(e);
        if(target instanceof IdentifierTree){
            String type=shape.type(names,target.toString());
            boolean accepted;
            if(e instanceof CompoundAssignmentTree){
                Tree.Kind operation=IntegralSemantics.compound(e.getKind());
                accepted=operation!=null&&(NumericSemantics.numeric(type)||"boolean".equals(type)&&BooleanSemantics.eager(operation))
                        &&expression(((CompoundAssignmentTree)e).getExpression(),names,depth+1,shape);
            }else accepted=NumericSemantics.scalarUpdate(e,name->shape.type(names,name),site->null);
            if(accepted&&shape.field(names,target.toString()))shape.writes=true;
            return accepted;
        }
        if(!(target instanceof ArrayAccessTree||target instanceof MemberSelectTree)||!expression(target,names,depth+1,shape))return false;
        if(e instanceof CompoundAssignmentTree&&(IntegralSemantics.compound(e.getKind())==null||!expression(((CompoundAssignmentTree)e).getExpression(),names,depth+1,shape)))return false;
        shape.writes=true;return true;
    }
    private static boolean expression(ExpressionTree e, Map<String,String> names, int depth, Shape shape) {
        if (depth > 24 || e == null) return false;
        if (e instanceof LiteralTree) return true;
        if(e instanceof CompoundAssignmentTree||e instanceof UnaryTree&&IntegralSemantics.step(e.getKind())!=null)return update(e,names,depth+1,shape);
        if(e instanceof NewClassTree){
            NewClassTree creation=(NewClassTree)e;
            if(creation.getClassBody()!=null||creation.getEnclosingExpression()!=null)return false;
            for(ExpressionTree arg:creation.getArguments())if(!expression(arg, names, depth+1, shape))return false;
            shape.writes=true;
            return true; // actual declaration/constructor proof is required by the executor
        }
        if(e instanceof MethodInvocationTree){
            MethodInvocationTree call=(MethodInvocationTree)e;
            ExpressionTree selection=call.getMethodSelect();
            if(selection instanceof IdentifierTree){
                for(ExpressionTree arg:call.getArguments())if(!expression(arg,names,depth+1,shape))return false;
            }else if(selection instanceof MemberSelectTree){
                MemberSelectTree select=(MemberSelectTree)selection;
                if(!expression(select.getExpression(),names,depth+1,shape)&&shape.declaredType.apply(call,names)==null)return false;
                for(ExpressionTree arg:call.getArguments())if(!expression(arg,names,depth+1,shape))return false;
            }else return false;
            shape.writes=true;
            return true;
        }
        if (e instanceof IdentifierTree) return shape.type(names,e.toString())!=null;
        if (e instanceof ParenthesizedTree) return expression(((ParenthesizedTree)e).getExpression(), names, depth + 1, shape);
        if (e instanceof MemberSelectTree) return shape.declaredType.apply(e,names)!=null
                ||expression(((MemberSelectTree)e).getExpression(), names, depth + 1, shape);
        if (e instanceof ArrayAccessTree) {
            ArrayAccessTree access = (ArrayAccessTree)e;
            return expression(access.getExpression(), names, depth + 1, shape) && expression(access.getIndex(), names, depth + 1, shape);
        }
        if(e instanceof SwitchExpressionTree){
            SwitchExpressionTree selection=(SwitchExpressionTree)e;
            return shape.control.valueSwitchRegion(selection)!=null
                    && expression(selection.getExpression(),names,depth+1,shape)
                    && switchCases(selection.getCases(),names,depth+1,shape,true);
        }
        if (e instanceof ConditionalExpressionTree) {
            ConditionalExpressionTree c = (ConditionalExpressionTree)e;
            return expression(c.getCondition(), names, depth + 1, shape) && expression(c.getTrueExpression(), names, depth + 1, shape) && expression(c.getFalseExpression(), names, depth + 1, shape);
        }
        // Reuse the interpreter's primitive-type proof; do not classify
        // object concatenation or unsupported numeric promotion as pure.
        if(NumericSemantics.type(e,name->shape.type(names,name),site->shape.declaredType.apply(site,names),0)!=null){
            if(e instanceof BinaryTree){BinaryTree b=(BinaryTree)e;return expression(b.getLeftOperand(),names,depth+1,shape)&&expression(b.getRightOperand(),names,depth+1,shape);}
            if(e instanceof TypeCastTree)return expression(((TypeCastTree)e).getExpression(),names,depth+1,shape);
            if(e instanceof UnaryTree&&IntegralSemantics.unary(e.getKind()))return expression(((UnaryTree)e).getExpression(),names,depth+1,shape);
        }
        if(e instanceof BinaryTree&&BooleanSemantics.eager(e.getKind())){
            BinaryTree b=(BinaryTree)e;
            return expression(b.getLeftOperand(),names,depth+1,shape)&&expression(b.getRightOperand(),names,depth+1,shape);
        }
        // Boolean operations still require the actual execution proof.
        if (e instanceof UnaryTree && e.getKind() == Tree.Kind.LOGICAL_COMPLEMENT) return expression(((UnaryTree)e).getExpression(), names, depth + 1, shape);
        if (e instanceof BinaryTree && (ValueFacts.comparison(e.getKind())||e.getKind()==Tree.Kind.CONDITIONAL_AND||e.getKind()==Tree.Kind.CONDITIONAL_OR)) {
            BinaryTree b = (BinaryTree)e;
            return expression(b.getLeftOperand(), names, depth + 1, shape) && expression(b.getRightOperand(), names, depth + 1, shape);
        }
        return false;
    }
}
