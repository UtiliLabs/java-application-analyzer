package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

import java.util.*;

/** 메서드의 반복 제어 구조를 한 번 해석한다. 초기화, 조건, 본문, 갱신 및 종료의 경계를 공유한다. */
final class LoopPlan {
    final StatementTree body;
    final ExpressionTree condition;
    final List<? extends StatementTree> initializers, updates;
    final boolean firstBody;
    final VariableTree element;
    final ExpressionTree iterable;
    final Counter counter;

    private LoopPlan(StatementTree body, ExpressionTree condition, List<? extends StatementTree> initializers,
                     List<? extends StatementTree> updates, boolean firstBody, VariableTree element,
                     ExpressionTree iterable, Counter counter) {
        this.body=body; this.condition=condition; this.initializers=initializers; this.updates=updates;
        this.firstBody=firstBody; this.element=element; this.iterable=iterable; this.counter=counter;
    }

    static LoopPlan of(StatementTree statement) {
        if(statement instanceof ForLoopTree){
            ForLoopTree f=(ForLoopTree)statement;
            return new LoopPlan(f.getStatement(),f.getCondition(),f.getInitializer(),f.getUpdate(),false,null,null,Counter.of(f));
        }
        if(statement instanceof EnhancedForLoopTree){
            EnhancedForLoopTree f=(EnhancedForLoopTree)statement;
            return new LoopPlan(f.getStatement(),null,Collections.emptyList(),Collections.emptyList(),false,f.getVariable(),f.getExpression(),null);
        }
        if(statement instanceof WhileLoopTree){
            WhileLoopTree w=(WhileLoopTree)statement;
            return new LoopPlan(w.getStatement(),w.getCondition(),Collections.emptyList(),Collections.emptyList(),false,null,null,null);
        }
        if(statement instanceof DoWhileLoopTree){
            DoWhileLoopTree w=(DoWhileLoopTree)statement;
            return new LoopPlan(w.getStatement(),w.getCondition(),Collections.emptyList(),Collections.emptyList(),true,null,null,null);
        }
        return null;
    }

    /** 증가하는 int 반복 변수의 선언·조건·갱신이 일치하고 본문에서 변경하지 않는 경우만 수치 범위를 제공한다. */
    static final class Counter {
        final String name;
        final int start, step;
        final Integer end;
        final String boundName;
        final boolean inclusive;
        private Counter(String name,int start,Integer end,boolean inclusive,String boundName,int step){this.name=name;this.start=start;this.end=end;this.inclusive=inclusive;this.boundName=boundName;this.step=step;}
        static Counter of(ForLoopTree f){
            if(f.getInitializer().size()!=1||f.getUpdate().size()!=1||!(f.getInitializer().get(0) instanceof VariableTree)||!(f.getCondition() instanceof BinaryTree))return null;
            VariableTree v=(VariableTree)f.getInitializer().get(0);
            Integer start=IntegralRange.intConstant(v.getInitializer());
            if(v.getType()!=null&&!v.getType().toString().equals("int")||start==null)return null;
            String name=v.getName().toString();BinaryTree test=(BinaryTree)f.getCondition();
            if(!(test.getLeftOperand() instanceof IdentifierTree)||!test.getLeftOperand().toString().equals(name)||!(test.getKind()==Tree.Kind.LESS_THAN||test.getKind()==Tree.Kind.LESS_THAN_EQUAL||test.getKind()==Tree.Kind.GREATER_THAN||test.getKind()==Tree.Kind.GREATER_THAN_EQUAL))return null;
            ExpressionTree update=f.getUpdate().get(0).getExpression();
            Integer step=IntegralRange.delta(update,name);
            boolean ascending=test.getKind()==Tree.Kind.LESS_THAN||test.getKind()==Tree.Kind.LESS_THAN_EQUAL;
            if(step==null||step==0||ascending!=(step>0))return null;
            ExpressionTree right=test.getRightOperand();Integer end=IntegralRange.intConstant(right);
            if(end==null&&!(right instanceof IdentifierTree)||right.toString().equals(name))return null;
            boolean inclusive=test.getKind()==Tree.Kind.LESS_THAN_EQUAL||test.getKind()==Tree.Kind.GREATER_THAN_EQUAL;
            // <= MAX_VALUE는 오버플로가 가능하므로 증가 범위를 단정할 수 없다.
            if(end==null&&(inclusive||step!=1))return null;
            String bound=end==null?right.toString():null;
            final boolean[] written={false};
            new TreeScanner<Void,Void>(){
                private boolean counterOrBound(String value){return value.equals(name)||value.equals(bound);}
                private void write(ExpressionTree e){
                    ExpressionTree target=PathValueSemantics.unwrap(e);
                    if(target instanceof IdentifierTree&&counterOrBound(target.toString()))written[0]=true;
                }
                @Override public Void visitAssignment(AssignmentTree n,Void unused){write(n.getVariable());return super.visitAssignment(n,unused);}
                @Override public Void visitCompoundAssignment(CompoundAssignmentTree n,Void unused){write(n.getVariable());return super.visitCompoundAssignment(n,unused);}
                @Override public Void visitUnary(UnaryTree n,Void unused){if(Arrays.asList(Tree.Kind.PREFIX_INCREMENT,Tree.Kind.POSTFIX_INCREMENT,Tree.Kind.PREFIX_DECREMENT,Tree.Kind.POSTFIX_DECREMENT).contains(n.getKind()))write(n.getExpression());return super.visitUnary(n,unused);}
                @Override public Void visitVariable(VariableTree n,Void unused){if(counterOrBound(n.getName()))written[0]=true;return super.visitVariable(n,unused);}
            }.scan(f.getStatement(),null);
            if(written[0])return null;
            Counter result=new Counter(name,start,end,inclusive,bound,step);
            if(end!=null){long after=result.start+result.count()*step;if(after<Integer.MIN_VALUE||after>Integer.MAX_VALUE)return null;}
            return result;
        }
        long count(){if(end==null)return -1;long distance=(step>0?(long)end-start:(long)start-end)+(inclusive?1:0);return distance<=0?0:(distance-1)/Math.abs((long)step)+1;}
        long lastBody(){return end==null?Integer.MAX_VALUE-1L:(long)end-(inclusive?0:1);}
    }
}
