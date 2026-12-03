package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** 값 도메인과 독립적인 Java 패턴 변수의 어휘 범위와 복원 계약. */
final class PatternScope {
    private PatternScope() {}
    /** 패턴 지역 변수에 Heap에서 읽은 값과 스칼라 사실을 함께 저장한다. */
    static <V> boolean bind(FlowPath<V> path,TypePatternTree pattern,String type,EvaluatedValue<V> packet){
        String name=pattern.getName();
        if(path.locals.contains(name)||path.patternBindings.containsKey(name))return false;
        PathValueSemantics.declareLocal(path,name,type);
        path.patternBindings.put(name,pattern);
        PathValueSemantics.storeLocal(path,name,type,packet,value->value);
        return true;
    }
    static <V> void restorePattern(FlowPath<V> before,FlowPath<V> out,String name){
        before.binding(name).restore(out,name);
    }
    /** Lexical pattern scope is a syntactic property, independent of proven reachability.
     * Do not leak a binding from a statically certain branch into a field of the same name. */
    static <V> void retainPatterns(FlowPath<V> before,FlowPath<V> out,Map<String,TypePatternTree> allowed){
        for(String name:new HashSet<>(out.patternBindings.keySet()))if(!before.patternBindings.containsKey(name)&&allowed.get(name)!=out.patternBindings.get(name))restorePattern(before,out,name);
    }
    private static void patternDeclarations(Tree node,Map<String,TypePatternTree> result,int depth){
        if(depth>16)return;if(node instanceof TypePatternTree){TypePatternTree p=(TypePatternTree)node;result.put(p.getName(),p);}
        else if(node instanceof RecordPatternTree)for(Tree child:((RecordPatternTree)node).getPatterns())patternDeclarations(child,result,depth+1);
    }
    private static Map<String,TypePatternTree> intersection(Map<String,TypePatternTree> a,Map<String,TypePatternTree> b){a.entrySet().removeIf(e->b.get(e.getKey())!=e.getValue());return a;}
    static Map<String,TypePatternTree> patternScope(ExpressionTree e,boolean truth,int depth){
        Map<String,TypePatternTree> result=new HashMap<>();if(e==null||depth>16)return result;
        if(e instanceof ParenthesizedTree)return patternScope(((ParenthesizedTree)e).getExpression(),truth,depth+1);
        if(e.getKind()==Tree.Kind.LOGICAL_COMPLEMENT)return patternScope(((UnaryTree)e).getExpression(),!truth,depth+1);
        if(e instanceof InstanceOfTree){if(truth)patternDeclarations(((InstanceOfTree)e).getPattern(),result,depth+1);return result;}
        if(e instanceof BinaryTree&&(e.getKind()==Tree.Kind.CONDITIONAL_AND||e.getKind()==Tree.Kind.CONDITIONAL_OR)){
            BinaryTree b=(BinaryTree)e;boolean and=e.getKind()==Tree.Kind.CONDITIONAL_AND;
            Map<String,TypePatternTree> right=patternScope(b.getLeftOperand(),and,depth+1);right.putAll(patternScope(b.getRightOperand(),truth,depth+1));
            return truth==and?right:intersection(patternScope(b.getLeftOperand(),!and,depth+1),right);
        }
        return result;
    }
    private static boolean abrupt(StatementTree stmt,int depth){
        if(stmt==null||depth>16)return false;
        if(stmt instanceof ReturnTree||stmt instanceof ThrowTree||stmt instanceof BreakTree||stmt instanceof ContinueTree)return true;
        if(stmt instanceof BlockTree){List<? extends StatementTree> children=((BlockTree)stmt).getStatements();return !children.isEmpty()&&abrupt(children.get(children.size()-1),depth+1);}
        if(stmt instanceof IfTree){IfTree b=(IfTree)stmt;return abrupt(b.getThenStatement(),depth+1)&&abrupt(b.getElseStatement(),depth+1);}
        return false;
    }
    static Map<String,TypePatternTree> normalPatternScope(IfTree branch){
        boolean yes=abrupt(branch.getThenStatement(),0),no=abrupt(branch.getElseStatement(),0);
        if(yes&&no)return Collections.emptyMap();
        if(yes)return patternScope(branch.getCondition(),false,0);if(no)return patternScope(branch.getCondition(),true,0);
        return intersection(patternScope(branch.getCondition(),true,0),patternScope(branch.getCondition(),false,0));
    }
}
