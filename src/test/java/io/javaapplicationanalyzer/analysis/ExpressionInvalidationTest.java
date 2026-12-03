package io.javaapplicationanalyzer.analysis;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import java.util.*;
/** Independent syntax expectations for conservative transfer plans. */
public final class ExpressionInvalidationTest {
 private static int checks;
 private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
 private static ExpressionTree tree(String text)throws Exception{
 CompilationUnitTree unit=ParserAdapter.parse("class A { Object f(){return "+text+";} }");
 MethodTree method=(MethodTree)((ClassTree)unit.getTypeDecls().get(0)).getMembers().get(0);
 return ((ReturnTree)method.getBody().getStatements().get(0)).getExpression();}
 private static ExpressionInvalidation plan(String text)throws Exception{return ExpressionInvalidation.inspect(tree(text));}
 public static void main(String[] args)throws Exception{
 ExpressionInvalidation a=plan("x + y");check(a.references.equals(new HashSet<>(Arrays.asList("x","y"))),"binary names");check(a.assigned.isEmpty()&&!a.unknownCall&&!a.clearsAll,"binary no mutation");
 a=plan("(x = y) + (++z)");check(a.assigned.equals(new HashSet<>(Arrays.asList("x","z"))),"assignment and increment");check(!a.unknownCall&&!a.clearsAll,"local writes");
 a=plan("receiver.field = x");check(a.clearsAll,"member write invalidates heap");check(a.assigned.isEmpty(),"not a local assignment");
 a=plan("invoke(x, y++)");check(a.unknownCall,"call effect unknown");check(a.assigned.equals(Collections.singleton("y")),"argument increment");
 a=plan("(Runnable) () -> { receiver.change(); x++; }");check(a.references.containsAll(Arrays.asList("receiver","x")),"captured names");check(a.assigned.isEmpty()&&!a.unknownCall&&!a.clearsAll,"nested lambda not executed");
 a=plan("new Object(){void later(){receiver.change(); x++;}}");check(a.references.containsAll(Arrays.asList("receiver","x")),"anonymous body references");check(a.assigned.isEmpty()&&a.unknownCall&&!a.clearsAll,"constructor may execute, nested method does not");
 a=plan("array[index]++");check(a.clearsAll,"array write");a=plan("x += y");check(a.assigned.equals(Collections.singleton("x")),"compound assignment");
 a=plan("new Object(){Object f=receiver.change();{outer.field=x;}void later(){y++;}} ");check(a.unknownCall&&a.clearsAll,"anonymous allocation runs initializers");check(!a.assigned.contains("y"),"anonymous method delayed");
 a=plan("(Runnable) () -> {new Object(){Object f=receiver.change();{outer.field=x;}};} ");check(!a.unknownCall&&!a.clearsAll,"anonymous initializer inside lambda delayed");
 Map<String,Integer> nums=new HashMap<>();nums.put("x",1);nums.put("y",2);Map<String,String> refs=new HashMap<>();refs.put("x","value");refs.put("z","other");
 a=plan("x += y");a.forgetAssigned(nums,refs);check(nums.equals(Collections.singletonMap("y",2))&&refs.equals(Collections.singletonMap("z","other")),"shared scalar/reference invalidation");
 ExpressionInvalidation.Plans plans=new ExpressionInvalidation.Plans();ExpressionTree key=tree("x+y");ExpressionInvalidation cached=plans.get(key);check(cached==plans.get(key)&&plans.size()==1,"identity plan reuse");
 check(cached!=new ExpressionInvalidation.Plans().get(key),"independent entry cache");
 for(int i=0;i<260;i++)plans.get(tree("x+"+i));check(plans.size()==256,"bounded cache");
 check(plans.get(key)==cached,"original plan retained");
 boolean frozen=false;try{cached.references.clear();}catch(UnsupportedOperationException expected){frozen=true;}check(frozen,"cached facts immutable");
 System.out.println("Expression invalidation checks: "+checks+" passed");}
}
