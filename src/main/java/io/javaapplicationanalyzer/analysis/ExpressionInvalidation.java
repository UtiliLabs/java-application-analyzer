package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Immutable, syntax-only transfer plan shared by scalar facts and unsupported
 * heap/origin transfers. Delayed bodies contribute captures, not current writes.
 * Anonymous instance initializers execute during allocation, unlike methods. */
final class ExpressionInvalidation {
    final Set<String> references,assigned;
    final boolean clearsAll,unknownCall;
    private ExpressionInvalidation(Collector collected){
        references=Collections.unmodifiableSet(collected.references);
        assigned=Collections.unmodifiableSet(collected.assigned);
        clearsAll=collected.clearsAll;unknownCall=collected.unknownCall;
    }
    static ExpressionInvalidation inspect(ExpressionTree expression){
        Collector collected=new Collector();collected.scan(expression,null);
        return new ExpressionInvalidation(collected);
    }
    void forgetAssigned(Map<String,?> first,Map<String,?> second){
        for(String name:assigned){first.remove(name);second.remove(name);}
    }
    /** Bounded, analysis-entry-local reuse; does not retain semantic states. */
    static final class Plans {
        private static final int LIMIT=256;
        private final Map<ExpressionTree,ExpressionInvalidation> entries=new IdentityHashMap<>();
        ExpressionInvalidation get(ExpressionTree expression){
            ExpressionInvalidation prior=entries.get(expression);if(prior!=null)return prior;
            ExpressionInvalidation result=inspect(expression);
            if(entries.size()<LIMIT)entries.put(expression,result);
            return result;
        }
        int size(){return entries.size();}
    }
    private static final class Collector extends TreeScanner<Void,Void>{
        final Set<String> references=new HashSet<>(),assigned=new HashSet<>();
        boolean clearsAll,unknownCall;
        private int nested;
        private void write(ExpressionTree target){
            if(nested!=0)return;
            if(target instanceof IdentifierTree)assigned.add(((IdentifierTree)target).getName());else clearsAll=true;
        }
        @Override public Void visitIdentifier(IdentifierTree node,Void ignored){references.add(node.getName());return null;}
        @Override public Void visitAssignment(AssignmentTree node,Void ignored){write(node.getVariable());return super.visitAssignment(node,ignored);}
        @Override public Void visitCompoundAssignment(CompoundAssignmentTree node,Void ignored){write(node.getVariable());return super.visitCompoundAssignment(node,ignored);}
        @Override public Void visitUnary(UnaryTree node,Void ignored){
            switch(node.getKind()){
                case PREFIX_INCREMENT:case PREFIX_DECREMENT:case POSTFIX_INCREMENT:case POSTFIX_DECREMENT:write(node.getExpression());break;
                default:break;
            }
            return super.visitUnary(node,ignored);
        }
        @Override public Void visitMethodInvocation(MethodInvocationTree node,Void ignored){if(nested==0)unknownCall=true;return super.visitMethodInvocation(node,ignored);}
        @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void ignored){nested++;try{return super.visitLambdaExpression(node,ignored);}finally{nested--;}}
        @Override public Void visitClass(ClassTree node,Void ignored){nested++;try{return super.visitClass(node,ignored);}finally{nested--;}}
        @Override public Void visitNewClass(NewClassTree node,Void ignored){
            if(nested==0)unknownCall=true;
            ClassTree body=node.getClassBody();
            if(body==null)return super.visitNewClass(node,ignored);
            // The enclosing expression, constructor arguments, and anonymous
            // initializers are evaluated now. Method/nested type declarations
            // are not. The conservative plan never executes their bodies.
            for(Tree child:node.children())if(child!=body)scan(child,ignored);
            for(Tree member:body.getMembers()){
                if(member instanceof BlockTree||member instanceof VariableTree)scan(member,ignored);
                else {nested++;try{scan(member,ignored);}finally{nested--;}}
            }
            return null;
        }
    }
}
