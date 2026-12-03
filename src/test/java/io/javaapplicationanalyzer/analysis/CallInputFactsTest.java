package io.javaapplicationanalyzer.analysis;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Input scope, exact-call cache identity and Java argument-order contracts. */
public final class CallInputFactsTest {
    private static int checks;
    private static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);checks++;}
    private static ClassTree parse(String code)throws Exception{return (ClassTree)ParserAdapter.parse("class T {"+code+"}").getTypeDecls().get(0);}
    private static CallInputFacts capture(String expression,FlowPath<DataOrigin> caller,Set<String> callerStable,Set<String> bound)throws Exception{
        ClassTree t=parse("void f(){"+expression+";} void target(int n,String s,boolean flag){}");
        MethodInvocationTree call=(MethodInvocationTree)((ExpressionStatementTree)((MethodTree)t.getMembers().get(0)).getBody().getStatements().get(0)).getExpression();
        List<? extends VariableTree> params=((MethodTree)t.getMembers().get(1)).getParameters();
        List<? extends ExpressionTree> args=call.getArguments();
        List<ValueFacts> captured=new ArrayList<>();for(ExpressionTree arg:args)captured.add(PathValueSemantics.captureFacts(arg,caller,callerStable,Collections.emptyMap()));
        return CallInputFacts.capture(params,Arrays.asList(null,null,null),captured,bound,Collections.singleton("flag"));
    }
    public static void main(String[] args)throws Exception{
        Set<String> stable=Collections.singleton("gate");
        FlowPath<DataOrigin> caller=OriginValueAdapter.path(Collections.emptyMap(),Collections.emptyMap(),"");
        caller.locals.addAll(Arrays.asList("x","s","gate"));caller.receivers.put("x","int");caller.numbers.put("x",new IntegralRange(7,7));caller.referenceFacts.put("s",ReferenceValue.NULL);
        caller.domain=BooleanPathDomain.create(stable,Collections.singletonMap("gate",true));caller.domain.commonInto(caller.booleans);
        CallInputFacts direct=capture("target(3,null,true)",caller,stable,Collections.emptySet());
        check(direct.complete&&new IntegralRange(3,3).equals(direct.numbers.get("n")),"literal int input");
        check(direct.references.get("s")==ReferenceValue.NULL&&Boolean.TRUE.equals(direct.flags.get("flag")),"literal null/boolean input");
        CallInputFacts local=capture("target(x,s,gate)",caller,stable,Collections.emptySet());
        check(local.complete&&new IntegralRange(7,7).equals(local.numbers.get("n")),"stable local int input");
        check(local.references.get("s")==ReferenceValue.NULL&&Boolean.TRUE.equals(local.flags.get("flag")),"stable null and boolean input");
        FlowPath<DataOrigin> callee=OriginValueAdapter.path(Collections.emptyMap(),Collections.emptyMap(),"");callee.locals.addAll(Arrays.asList("n","s","flag"));local.seed(callee,Collections.singleton("flag"));
        check(!callee.numbers.containsKey("x")&&!callee.booleans.containsKey("gate"),"caller names do not escape");
        check(new IntegralRange(7,7).equals(callee.numbers.get("n"))&&Boolean.TRUE.equals(callee.booleans.get("flag")),"callee owns parameter facts");
        callee.numbers.remove("n");check(caller.numbers.containsKey("x")&&local.numbers.containsKey("n"),"callee changes cannot mutate input snapshot");
        CallInputFacts unsafe=capture("target(x,s,change())",caller,stable,Collections.emptySet());
        check(!unsafe.complete&&unsafe.numbers.containsKey("n")&&unsafe.references.containsKey("s"),"earlier facts preserved even when later argument is unknown");
        CallInputFacts unsafeLiteral=capture("target(3,null,change())",caller,stable,Collections.emptySet());
        check(!unsafeLiteral.complete&&unsafeLiteral.numbers.containsKey("n")&&unsafeLiteral.references.containsKey("s"),"literal proof survives later effect");
        CallInputFacts absent=capture("target(unknown,missing,true)",caller,stable,Collections.emptySet());
        check(!absent.complete&&absent.numbers.isEmpty()&&absent.references.isEmpty(),"missing origin not proven constant");
        CallInputFacts string=capture("target(3,\"synthetic\",true)",caller,stable,Collections.emptySet());
        check(string.complete&&string.references.get("s")==ReferenceValue.STRING,"string type without storing literal text");
        CallInputFacts other=capture("target(4,null,true)",caller,stable,Collections.emptySet());
        check(!direct.equals(other)&&direct.equals(capture("target(3,null,true)",caller,stable,Collections.emptySet())),"semantic input equality");
        Object method=new Object(),heap=new Object();
        ExactCallCache.Key<String> k1=new ExactCallCache.Key<>(method,null,heap,1,Collections.emptyMap(),direct,Collections.emptySet());
        ExactCallCache.Key<String> k2=new ExactCallCache.Key<>(method,null,heap,1,Collections.emptyMap(),other,Collections.emptySet());
        ExactCallCache<String,String> cache=new ExactCallCache<>(4);cache.save(k1,new ExactCallCache.Summary<>("result",true,1,Collections.emptyList()));
        check(cache.get(k1)!=null&&cache.get(k2)==null,"cache cannot reuse summary for different numeric facts");
        try{local.numbers.clear();throw new AssertionError("mutable snapshot");}catch(UnsupportedOperationException expected){checks++;}
        FlowPath<DataOrigin> mutable=OriginValueAdapter.path(Collections.emptyMap(),Collections.emptyMap(),"");
        direct.seed(mutable,Collections.emptySet());
        check(Boolean.TRUE.equals(mutable.booleans.get("flag")),"mutable formal receives entry boolean fact without stable-domain membership");
        cache.save(k1,new ExactCallCache.Summary<>("result",null,1,Collections.emptyList(),IntegralSemantics.result(7)));
        check(Integer.valueOf(7).equals(IntegralSemantics.exact(cache.get(k1).returnFacts))&&cache.get(k2)==null,"exact cache replays only matching return facts");
        System.out.println("Common call input facts checks: "+checks+" passed");
    }
}
