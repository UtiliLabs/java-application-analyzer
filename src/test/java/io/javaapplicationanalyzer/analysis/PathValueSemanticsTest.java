package io.javaapplicationanalyzer.analysis;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
/** Mixed-domain truth, safe local updates, and sibling isolation. */
public final class PathValueSemanticsTest {
    private static int checks;
    private static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);checks++;}
    private static ExpressionTree expression(String text)throws Exception{
        ClassTree type=(ClassTree)ParserAdapter.parse("class T { Object f(){return "+text+";} }").getTypeDecls().get(0);
        return ((ReturnTree)((MethodTree)type.getMembers().get(0)).getBody().getStatements().get(0)).getExpression();
    }
    public static void main(String[] args)throws Exception{
        Set<String> stable=new HashSet<>(Arrays.asList("flag","other"));
        FlowPath<DataOrigin> path=OriginValueAdapter.path(Collections.emptyMap(),Collections.emptyMap(),"");
        path.domain=BooleanPathDomain.create(stable,Collections.emptyMap());
        path.locals.addAll(Arrays.asList("n","s"));path.receivers.put("n","int");path.receivers.put("s","String");
        PathValueSemantics.storeFacts(path,"n","int",new EvaluatedValue<>(null,IntegralSemantics.result(2).typed("int")));
        EvaluatedValue<DataOrigin> nil=new EvaluatedValue<>(null,ValueFacts.syntax(expression("null"),null));
        PathValueSemantics.storeFacts(path,"s","String",nil);
        check(Boolean.TRUE.equals(PathValueSemantics.condition(expression("n==2 && s==null"),path,stable)),"numeric and reference conjunction");
        check(Boolean.TRUE.equals(PathValueSemantics.condition(expression("(flag || n==2) && (s==null || !flag)"),path,stable)),"mixed tautology");
        check(Boolean.FALSE.equals(PathValueSemantics.condition(expression("(flag && n==2) && (!flag && s==null)"),path,stable)),"mixed contradiction");
        check(PathValueSemantics.condition(expression("flag && unknown==null"),path,stable)==null,"unknown not false");
        FlowPath<DataOrigin> left=path.fork("left");PathValueSemantics.restrict(left,expression("flag && n==2"),true,stable);
        check(Boolean.TRUE.equals(left.booleans.get("flag")),"mixed domain restriction");
        check(!path.booleans.containsKey("flag"),"sibling domain independent");
        FlowPath<DataOrigin> right=path.fork("right");PathValueSemantics.restrict(right,expression("flag && unknown==null"),true,stable);
        check(Boolean.TRUE.equals(right.booleans.get("flag"))&&!right.domain.empty(),"unknown leaf retains feasible assignments");
        PathValueSemantics.restrict(right,expression("flag || n==2"),false,stable);
        check(!right.feasible(),"impossible mixed branch rejected");
        FlowPath<DataOrigin> ref=path.fork("ref");ref.referenceFacts.remove("s");PathValueSemantics.restrict(ref,expression("!(s==null)"),true,stable);
        check(ref.referenceFacts.get("s")==ReferenceValue.NON_NULL,"negated null comparison");
        PathValueSemantics.storeFacts(path,"field","String",nil);
        check(!path.referenceFacts.containsKey("field"),"field fact not cached");
        PathValueSemantics.storeFacts(path,"n","int",path.readBinding("n"));
        check(new IntegralRange(2,2).equals(path.numbers.get("n")),"self-assignment keeps fact");
        ValueFacts before=PathValueSemantics.captureFacts(expression("n"),path,stable,Collections.emptyMap());
        ValueFacts step=NumericSemantics.calculate(Tree.Kind.PLUS,before,IntegralSemantics.result(1),"int");
        PathValueSemantics.storeFacts(path,"n","int",new EvaluatedValue<>(null,step));
        check(IntegralSemantics.exact(step)==3,"scalar transfer");
        check(new IntegralRange(3,3).equals(path.numbers.get("n")),"increment result");
        PathValueSemantics.storeFacts(path,"n","int",new EvaluatedValue<>(null,IntegralSemantics.result(Integer.MAX_VALUE).typed("int")));
        before=PathValueSemantics.captureFacts(expression("n"),path,stable,Collections.emptyMap());
        step=NumericSemantics.calculate(Tree.Kind.PLUS,before,IntegralSemantics.result(1),"int");
        PathValueSemantics.storeFacts(path,"n","int",new EvaluatedValue<>(null,step));
        check(IntegralSemantics.exact(step)==Integer.MIN_VALUE,"overflow transfer recognized");
        check(new IntegralRange(Integer.MIN_VALUE,Integer.MIN_VALUE).equals(path.numbers.get("n")),"Java overflow width");
        check(PathValueSemantics.condition(expression("call() || n==2"),path,stable)==null,"effects cannot be pre-evaluated");
        ExpressionTree formula=expression("(flag && n<0) || (!other && s==null)");
        for(boolean a:new boolean[]{false,true})for(boolean b:new boolean[]{false,true})for(int n:new int[]{-1,0,1})for(boolean isNull:new boolean[]{false,true}){
            FlowPath<DataOrigin> p=path.fork("oracle");p.domain=BooleanPathDomain.create(stable,Collections.emptyMap());p.restrict("flag",a);p.restrict("other",b);
            p.numbers.put("n",new IntegralRange(n,n));p.referenceFacts.put("s",isNull?ReferenceValue.NULL:ReferenceValue.STRING);
            check(Boolean.valueOf((a&&n<0)||(!b&&isNull)).equals(PathValueSemantics.condition(formula,p,stable)),"oracle "+a+b+n+isNull);
        }
        System.out.println("PathValueSemanticsTest: "+checks+" checks passed");
    }
}
