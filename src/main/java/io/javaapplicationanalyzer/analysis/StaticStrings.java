package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

import java.util.*;

/** 제한된 지역 문자열 값 분석. 값 자체는 보고서에 게시하지 않는다.
 * 순차 대입만 확정하며, 복합 제어에서 변경되는 변수는 해당 문장부터 미확인으로 처리한다. */
final class StaticStrings {
    private final Map<ExpressionTree,String> at = new IdentityHashMap<>();
    private final Map<String,String> values = new HashMap<>();
    private final Set<String> eligible = new HashSet<>();
    StaticStrings(MethodTree method, Set<String> ambiguous) {
        if(method.getBody()==null)return;
        for(StatementTree stmt:method.getBody().getStatements())if(stmt instanceof VariableTree){
            VariableTree var=(VariableTree)stmt;
            if(var.getType()!=null&&var.getType().toString().matches("String|java[.]lang[.]String")&&!ambiguous.contains(var.getName().toString()))eligible.add(var.getName().toString());
        }
        for(StatementTree stmt:method.getBody().getStatements()){
            Set<String> changed=new HashSet<>();
            new TreeScanner<Void,Void>(){
                private void write(ExpressionTree e){if(e instanceof IdentifierTree)changed.add(e.toString());}
                @Override public Void visitAssignment(AssignmentTree a,Void n){write(a.getVariable());return super.visitAssignment(a,n);}
                @Override public Void visitCompoundAssignment(CompoundAssignmentTree a,Void n){write(a.getVariable());return super.visitCompoundAssignment(a,n);}
                @Override public Void visitUnary(UnaryTree u,Void n){switch(u.getKind()){case PREFIX_INCREMENT:case POSTFIX_INCREMENT:case PREFIX_DECREMENT:case POSTFIX_DECREMENT:write(u.getExpression());default:break;}return super.visitUnary(u,n);}
                @Override public Void visitClass(ClassTree c,Void n){return null;}
            }.scan(stmt,null);
            AssignmentTree assignment=stmt instanceof ExpressionStatementTree&&((ExpressionStatementTree)stmt).getExpression() instanceof AssignmentTree?(AssignmentTree)((ExpressionStatementTree)stmt).getExpression():null;
            // 단순 대입의 RHS만 이전 값을 볼 수 있다. 중첩 쓰기는 모두 보수적으로 제거한다.
            String target=assignment!=null&&assignment.getVariable() instanceof IdentifierTree?assignment.getVariable().toString():null;
            boolean simple=target!=null&&changed.size()==1&&value(assignment.getExpression(),values,0)!=null;
            if(!simple)for(String name:changed)values.remove(name);
            new TreeScanner<Void,Void>(){
                @Override public Void scan(Tree tree,Void n){
                    if(tree instanceof ExpressionTree){String v=value((ExpressionTree)tree,values,0);if(v!=null)at.put((ExpressionTree)tree,v);}
                    return super.scan(tree,n);
                }
                @Override public Void visitClass(ClassTree c,Void n){return null;}
                @Override public Void visitLambdaExpression(LambdaExpressionTree e,Void n){return null;}
            }.scan(stmt,null);
            if(stmt instanceof VariableTree){VariableTree v=(VariableTree)stmt;set(v.getName().toString(),value(v.getInitializer(),values,0));}
            if(target!=null)set(target,simple?value(assignment.getExpression(),values,0):null);
        }
    }
    private void set(String name,String value){if(!eligible.contains(name)||value==null)values.remove(name);else values.put(name,value);}
    String get(ExpressionTree e){String result=at.get(e);return result!=null?result:value(e,Collections.emptyMap(),0);}
    private static String value(ExpressionTree e,Map<String,String> vars,int depth){
        if(e==null||depth>16)return null;
        if(e instanceof LiteralTree){Object v=((LiteralTree)e).getValue();return v instanceof String&&((String)v).length()<=4096?(String)v:null;}
        if(e instanceof IdentifierTree)return vars.get(e.toString());
        if(e instanceof ParenthesizedTree)return value(((ParenthesizedTree)e).getExpression(),vars,depth+1);
        if(e instanceof BinaryTree&&e.getKind()==Tree.Kind.PLUS){BinaryTree b=(BinaryTree)e;String l=value(b.getLeftOperand(),vars,depth+1),r=value(b.getRightOperand(),vars,depth+1);return l!=null&&r!=null&&l.length()+r.length()<=4096?l+r:null;}
        return null;
    }
}
