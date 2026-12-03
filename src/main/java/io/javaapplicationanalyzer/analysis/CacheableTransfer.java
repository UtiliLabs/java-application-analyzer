package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

/** Admission for replayable exact call summaries. The effect executor, not this
 * syntactic filter, establishes the actual result and writes. No allocation,
 * call, exceptional transfer, implicit external event or unbounded region may
 * enter this cache. Branches and local assignments use the same normal engine. */
final class CacheableTransfer {
    private CacheableTransfer(){}
    static boolean body(BlockTree block){return statement(block,0);}
    private static boolean statement(StatementTree statement,int depth){
        if(depth>16)return false;
        if(statement==null||statement.getKind()==Tree.Kind.EMPTY_STATEMENT)return true;
        if(statement instanceof BlockTree){
            BlockTree block=(BlockTree)statement;
            if(block.getStatements().size()>128)return false;
            for(StatementTree child:block.getStatements())if(!statement(child,depth+1))return false;
            return true;
        }
        if(statement instanceof IfTree){
            IfTree branch=(IfTree)statement;
            return expression(branch.getCondition(),depth+1)&&statement(branch.getThenStatement(),depth+1)&&statement(branch.getElseStatement(),depth+1);
        }
        if(statement instanceof ReturnTree){ExpressionTree value=((ReturnTree)statement).getExpression();return value==null||expression(value,depth+1);}
        if(statement instanceof VariableTree)return expression(((VariableTree)statement).getInitializer(),depth+1);
        if(statement instanceof ExpressionStatementTree){
            ExpressionTree expression=((ExpressionStatementTree)statement).getExpression();
            if(!(expression instanceof AssignmentTree))return false;
            AssignmentTree assignment=(AssignmentTree)expression;
            return expression(assignment.getVariable(),depth+1)&&expression(assignment.getExpression(),depth+1);
        }
        return false;
    }
    private static boolean expression(ExpressionTree value,int depth){
        if(value==null||depth>24)return false;
        if(value instanceof IdentifierTree||value instanceof LiteralTree)return true;
        if(value instanceof ParenthesizedTree)return expression(((ParenthesizedTree)value).getExpression(),depth+1);
        if(value instanceof MemberSelectTree)return expression(((MemberSelectTree)value).getExpression(),depth+1);
        if(value instanceof ArrayAccessTree){
            ArrayAccessTree access=(ArrayAccessTree)value;
            return access.getIndex() instanceof LiteralTree&&((LiteralTree)access.getIndex()).getValue() instanceof Integer&&expression(access.getExpression(),depth+1);
        }
        if(value instanceof UnaryTree&&value.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)return expression(((UnaryTree)value).getExpression(),depth+1);
        if(value instanceof BinaryTree){
            switch(value.getKind()){
                case CONDITIONAL_AND:case CONDITIONAL_OR:case EQUAL_TO:case NOT_EQUAL_TO:
                    BinaryTree binary=(BinaryTree)value;return expression(binary.getLeftOperand(),depth+1)&&expression(binary.getRightOperand(),depth+1);
                default:return false;
            }
        }
        if(value instanceof ConditionalExpressionTree){ConditionalExpressionTree branch=(ConditionalExpressionTree)value;return expression(branch.getCondition(),depth+1)&&expression(branch.getTrueExpression(),depth+1)&&expression(branch.getFalseExpression(),depth+1);}
        return false;
    }
}
