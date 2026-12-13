package io.javaapplicationanalyzer.analysis;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Independent common interpreter contract, without a business analyzer. */
public final class ValueEvaluatorTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    private static ExpressionTree parse(String expression)throws Exception{
        ClassTree type=(ClassTree)ParserAdapter.parse("class T { Object f(){return "+expression+";} }").getTypeDecls().get(0);
        return ((ReturnTree)((MethodTree)type.getMembers().get(0)).getBody().getStatements().get(0)).getExpression();
    }
    private static DataOrigin value(String name){return new DataOrigin(name,"String",DataOrigin.Protection.ORIGINAL,Collections.emptyList());}
    private static final class Domain implements ValueEvaluator.Domain<DataOrigin,StandardReceiver.Factory> {
        final List<String> events=new ArrayList<>();final Map<String,DataOrigin> roots=new HashMap<>();
        int remaining=1000;boolean stopped,protocol,choose,fieldEnabled,nullFieldReceiver,numericIndex,charArray;ValueEvaluator.CallOperands<DataOrigin,StandardReceiver.Factory> last;
        public boolean begin(int nesting){if(stopped||remaining--<=0){stopped=true;return false;}return true;}
        public boolean limited(){return stopped;}
        public DataOrigin literal(LiteralTree site){return null;}
        public DataOrigin read(String name){events.add("read:"+name);return roots.get(name);}
        ReferenceValue.Nullness nullness=ReferenceValue.Nullness.NON_NULL;Integer length=1;
        RuntimeTypeRelations.Relation storeRelation=RuntimeTypeRelations.Relation.YES;
        public RuntimeTypeRelations.Relation arrayStorePacket(AssignmentTree site,DataOrigin array,EvaluatedValue<DataOrigin> value){return storeRelation;}
        public ReferenceValue.Nullness arrayNullness(ExpressionTree receiver,DataOrigin array){return nullness;}
        public Integer arrayLength(DataOrigin array){return length;}
        public Integer integerFact(ExpressionTree site,DataOrigin value){return IntegralRange.intConstant(site);}
        public DataOrigin signedLiteral(UnaryTree site,DataOrigin value){return null;}
        public void runtimeFault(ExpressionTree site,ValueEvaluator.RuntimeFault fault){events.add("fault:"+fault);}
        public EvaluatedValue<DataOrigin> arrayAssignPacket(AssignmentTree site,DataOrigin array,Integer index,EvaluatedValue<DataOrigin> value,RuntimeTypeRelations.Relation relation){events.add("write:"+array.path+":"+index);return value;}
        public EvaluatedValue<DataOrigin> arrayAccessPacket(ArrayAccessTree site,DataOrigin array,Integer index){events.add("slot");return new EvaluatedValue<>(array,ValueFacts.UNKNOWN);}
        public ValueEvaluator.ArrayPlan arrayPlan(NewArrayTree site,List<Integer> dimensions){return new ValueEvaluator.ArrayPlan("String",site.getInitializers()!=null?site.getInitializers().size():dimensions.get(0));}
        public void prepareArrayElement(ValueEvaluator.ArrayPlan plan,ExpressionTree element){}
        public boolean compatibleElement(ValueEvaluator.ArrayPlan plan,DataOrigin origin){return true;}
        public EvaluatedValue<DataOrigin> arrayPacket(NewArrayTree site,ValueEvaluator.ArrayPlan plan,Map<String,EvaluatedValue<DataOrigin>> slots){events.add("array:"+slots.size());return new EvaluatedValue<>(value("array"),ValueFacts.UNKNOWN);}
        public boolean fieldAssignmentSupported(MemberSelectTree site){return fieldEnabled;}
        public boolean fieldWrite(MemberSelectTree site,DataOrigin object,EvaluatedValue<DataOrigin> value){events.add("field:"+object.path+":"+site.getIdentifier());return true;}
        public ValueFacts facts(ExpressionTree site,DataOrigin value){
            return fieldEnabled&&site.toString().equals("r")
                    ?new ValueFacts(false,null,nullFieldReceiver?ReferenceValue.NULL:ReferenceValue.NON_NULL,null)
                    :ValueFacts.syntax(site,integerFact(site,value));
        }
        public String assignmentType(ExpressionTree site){return charArray&&site instanceof ArrayAccessTree?"char":null;}
        public EvaluatedValue<DataOrigin> memberPacket(MemberSelectTree site,DataOrigin object){events.add("member:"+site.getIdentifier());return new EvaluatedValue<>(object,new ValueFacts(false,null,ReferenceValue.NON_NULL,null));}
        public ExpressionTree selected(ConditionalExpressionTree site){return choose?site.getTrueExpression():null;}
        public ValueEvaluator.Protocol<DataOrigin> protocol(ExpressionTree site){if(protocol&&site instanceof MethodInvocationTree&&((MethodInvocationTree)site).getMethodSelect().toString().equals("protocol"))return new ValueEvaluator.Protocol<>(((MethodInvocationTree)site).getArguments(),args->{events.add("protocol");return args.get(0).origin;});return null;}
        public boolean supportsBinary(BinaryTree site){return site.getKind()==Tree.Kind.PLUS;}
        public DataOrigin binary(BinaryTree site,DataOrigin left,DataOrigin right){events.add("concat");return left==null?right:left;}
        public DataOrigin assign(AssignmentTree site,DataOrigin origin){String name=((IdentifierTree)site.getVariable()).getName();events.add("assign:"+name);roots.put(name,origin);return origin;}
        public DataOrigin construct(NewClassTree site,List<DataOrigin> args){events.add("construct");return value("new");}
        public StandardReceiver.Factory factory(MethodInvocationTree site,ExpressionTree receiver){return null;}
        public void unknownReceiver(ExpressionTree receiver){events.add("unknown receiver");}
        public DataOrigin invoke(MethodInvocationTree site,ValueEvaluator.CallOperands<DataOrigin,StandardReceiver.Factory> args){last=args;events.add("invoke:"+site.getMethodSelect());return value("call");}
        public EvaluatedValue<DataOrigin> invokePacket(MethodInvocationTree site,ValueEvaluator.CallOperands<DataOrigin,StandardReceiver.Factory> args){
            if(!numericIndex)return ValueEvaluator.Domain.super.invokePacket(site,args);
            invoke(site,args);
            return new EvaluatedValue<>(null,IntegralSemantics.result(0));
        }
        public void unresolved(ExpressionTree site,ValueEvaluator.Unresolved reason){events.add("unresolved:"+reason);}
    }
    /** Another value domain runs the same engine without DataOrigin or a JDK
     * receiver factory. Literal and arithmetic values are first-class here. */
    private static final class NumericDomain implements ValueEvaluator.Domain<Integer,Void> {
        final Map<String,Integer> roots=new HashMap<>(); final List<String> events=new ArrayList<>();
        int budget=100; boolean stopped; int transfers; ValueEvaluator.CallOperands<Integer,Void> last;
        public boolean begin(int nesting){if(stopped||budget--<=0){stopped=true;return false;}return true;}
        public boolean limited(){return stopped;}
        public Integer read(String name){events.add("read:"+name);return roots.get(name);}
        public Integer literal(LiteralTree site){return site.getValue() instanceof Integer?(Integer)site.getValue():null;}
        public ReferenceValue.Nullness arrayNullness(ExpressionTree receiver,Integer array){return null;}
        public Integer arrayLength(Integer array){return null;}
        public Integer integerFact(ExpressionTree site,Integer value){return value;}
        public Integer signedLiteral(UnaryTree site,Integer value){return site.getKind()==Tree.Kind.UNARY_MINUS?-value:value;}
        public void runtimeFault(ExpressionTree site,ValueEvaluator.RuntimeFault fault){events.add("fault:"+fault);}
        public EvaluatedValue<Integer> arrayAssignPacket(AssignmentTree site,Integer array,Integer index,EvaluatedValue<Integer> value,RuntimeTypeRelations.Relation relation){throw new AssertionError();}
        public EvaluatedValue<Integer> arrayAccessPacket(ArrayAccessTree site,Integer array,Integer index){throw new AssertionError();}
        public ValueEvaluator.ArrayPlan arrayPlan(NewArrayTree site,List<Integer> dimensions){return null;}
        public void prepareArrayElement(ValueEvaluator.ArrayPlan plan,ExpressionTree element){throw new AssertionError();}
        public boolean compatibleElement(ValueEvaluator.ArrayPlan plan,Integer value){return false;}
        public EvaluatedValue<Integer> arrayPacket(NewArrayTree site,ValueEvaluator.ArrayPlan plan,Map<String,EvaluatedValue<Integer>> slots){throw new AssertionError();}
        public EvaluatedValue<Integer> memberPacket(MemberSelectTree site,Integer object){throw new AssertionError();}
        public ExpressionTree selected(ConditionalExpressionTree site){return null;}
        public ValueEvaluator.Protocol<Integer> protocol(ExpressionTree site){return null;}
        public boolean supportsBinary(BinaryTree site){return site.getKind()==Tree.Kind.PLUS||site.getKind()==Tree.Kind.MULTIPLY;}
        public Integer binary(BinaryTree site,Integer left,Integer right){transfers++;if(left==null||right==null)return null;return site.getKind()==Tree.Kind.PLUS?left+right:left*right;}
        public Integer assign(AssignmentTree site,Integer value){String name=site.getVariable().toString();events.add("assign:"+name);roots.put(name,value);return value;}
        public Integer construct(NewClassTree site,List<Integer> arguments){throw new AssertionError();}
        public Void factory(MethodInvocationTree site,ExpressionTree receiver){return null;}
        public void unknownReceiver(ExpressionTree receiver){throw new AssertionError();}
        public Integer invoke(MethodInvocationTree site,ValueEvaluator.CallOperands<Integer,Void> operands){last=operands;transfers++;return operands.arguments.get(0);}
        public void unresolved(ExpressionTree site,ValueEvaluator.Unresolved reason){events.add("unresolved:"+reason);}
    }
    private static Domain fixture(){Domain d=new Domain();d.roots.put("a",value("a"));d.roots.put("b",value("b"));d.roots.put("r",value("receiver"));return d;}
    public static void main(String[] args)throws Exception{
        NumericDomain comparisons=new NumericDomain();comparisons.roots.put("a",2);comparisons.roots.put("b",3);
        check(Boolean.TRUE.equals(new ValueEvaluator<>(comparisons).evaluatePacket(parse("a<b")).facts.flag)&&comparisons.events.equals(Arrays.asList("read:a","read:b")),"comparison consumes operands once in order");
        comparisons.events.clear();check(Boolean.TRUE.equals(new ValueEvaluator<>(comparisons).evaluatePacket(parse("a==(a=2)")).facts.flag)&&comparisons.events.equals(Arrays.asList("read:a","assign:a")),"comparison retains left evaluation snapshot");
        check(Boolean.FALSE.equals(new ValueEvaluator<>(comparisons).evaluatePacket(parse("a>=b")).facts.flag),"relational false");
        check(new ValueEvaluator<>(comparisons).evaluatePacket(parse("a==unknown")).facts.flag==null,"unknown comparison not false");
        check(Boolean.TRUE.equals(ValueFacts.comparison(Tree.Kind.EQUAL_TO,new ValueFacts(false,null,ReferenceValue.NULL,null),new ValueFacts(false,null,ReferenceValue.NULL,null)).flag),"null equality");
        check(Boolean.FALSE.equals(ValueFacts.comparison(Tree.Kind.EQUAL_TO,new ValueFacts(false,null,ReferenceValue.STRING,null),new ValueFacts(false,null,ReferenceValue.NULL,null)).flag),"non-null inequality");
        Domain d=fixture();DataOrigin original=d.roots.get("r"),newValue=d.roots.get("a");
        new ValueEvaluator<>(d).evaluate(parse("r.f(r=a,b)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","assign:r","read:b","invoke:r.f")),"receiver before arguments, left to right");
        check(d.last.receiverBefore==original&&d.roots.get("r")==newValue,"receiver capture not overwritten by argument assignment");
        check(d.last.arguments.equals(Arrays.asList(newValue,d.roots.get("b"))),"argument values retained in order");
        try{d.last.arguments.clear();throw new AssertionError("mutable operand packet");}catch(UnsupportedOperationException expected){checks++;}
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("r.g().f(a,b)"));check(d.events.equals(Arrays.asList("read:r","invoke:r.g","read:a","read:b","invoke:r.g().f")),"nested receiver executed first");
        check(d.last.receiverOrigin!=null,"evaluated receiver preserved");
        d=fixture();d.remaining=2;new ValueEvaluator<>(d).evaluate(parse("f(a,b)"));check(d.stopped&&d.events.equals(Collections.singletonList("read:a"))&&d.last==null,"budget stops incomplete invocation");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("new Box(a,b)"));check(d.events.equals(Arrays.asList("read:a","read:b","construct")),"constructor ordering");
        d=fixture();d.remaining=2;new ValueEvaluator<>(d).evaluate(parse("new Box(a,b)"));check(d.stopped&&!d.events.contains("construct"),"incomplete constructor not transferred");
        d=fixture();d.protocol=true;DataOrigin result=new ValueEvaluator<>(d).evaluate(parse("protocol(a,b)"));check(d.events.equals(Arrays.asList("read:a","read:b","protocol"))&&result==d.roots.get("a"),"protocol consumes completed ordered operands");
        d=fixture();d.protocol=true;d.remaining=2;new ValueEvaluator<>(d).evaluate(parse("protocol(a,b)"));check(!d.events.contains("protocol"),"no publication for interrupted protocol");
        d=fixture();d.choose=true;new ValueEvaluator<>(d).evaluate(parse("flag?a:b"));check(d.events.equals(Collections.singletonList("read:a")),"selected branch only");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("flag?a:b"));check(d.events.equals(Collections.singletonList("unresolved:CONDITIONAL")),"unknown conditional not guessed");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("\"x\"+a"));check(d.events.equals(Arrays.asList("read:a","concat")),"constant concatenation transfer");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("new String[]{a,b}"));check(d.events.equals(Arrays.asList("read:a","read:b","array:2")),"array slots evaluated in order");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("new String[]{f(a),b=a,b}"));
        check(d.events.equals(Arrays.asList("read:a","invoke:f","read:a","assign:b","read:b","array:3")),"array initializers share general ordered evaluation");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("new String[]{a,b==null?b:a,f(b)}"));
        check(d.events.equals(Arrays.asList("read:a","unresolved:CONDITIONAL","unresolved:ARRAY_ELEMENT")),"unresolved element cannot publish array or execute later elements");
        d=fixture();d.length=1;d.nullness=ReferenceValue.Nullness.NON_NULL;new ValueEvaluator<>(d).evaluate(parse("new String[]{r[1],f(b)}"));
        check(d.events.equals(Arrays.asList("read:r","fault:ARRAY_BOUNDS")),"fault in initializer prevents later evaluation and allocation publication");
        d=fixture();d.remaining=2;new ValueEvaluator<>(d).evaluate(parse("new String[]{a,b}"));check(d.stopped&&!d.events.contains("array:2"),"incomplete array not published");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("new Box().f(a)"));
        check(d.events.equals(Arrays.asList("construct","read:a","invoke:new Box().f"))
                &&d.last.receiverOrigin.path.equals("new"),"constructed receiver evaluated once before arguments: "+d.events);
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("r.field=a"));check(d.events.equals(Collections.singletonList("unresolved:EXPRESSION")),"unsupported nested assignment cannot certify effects");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("f(null)"));check(d.last.arguments.size()==1&&d.last.arguments.get(0)==null,"literal origin absence retained, no false proof");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("(r).f(a)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:(r).f")),"parenthesized receiver captured once");
        NumericDomain numeric=new NumericDomain();numeric.roots.put("x",2);
        check(Integer.valueOf(8).equals(new ValueEvaluator<>(numeric).evaluate(parse("x+(x=3)*2"))),"generic scalar domain and left-to-right binary evaluation");
        check(numeric.events.equals(Arrays.asList("read:x","assign:x"))&&numeric.roots.get("x")==3,"generic assignment occurs after left operand");
        numeric=new NumericDomain();numeric.budget=2;
        check(new ValueEvaluator<>(numeric).evaluate(parse("1+2"))==null&&numeric.transfers==0&&numeric.stopped,"incomplete ordinary binary never transfers");
        numeric=new NumericDomain();new ValueEvaluator<>(numeric).evaluate(parse("x&&y"));
        check(numeric.events.equals(Collections.singletonList("unresolved:EXPRESSION")),"atomic engine cannot override short circuit scheduling");
        d=fixture();d.numericIndex=true;new ValueEvaluator<>(d).evaluate(parse("r[f(a)]"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:f","slot")),"array index evaluated after receiver");
        d=fixture();d.nullness=ReferenceValue.Nullness.NULL;new ValueEvaluator<>(d).evaluate(parse("f(r[g(a)],b)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:g","fault:NULL_ARRAY")),"null array check after index, no later argument or invocation");
        d=fixture();d.length=1;new ValueEvaluator<>(d).evaluate(parse("f(r[-1],b)"));
        check(d.events.equals(Arrays.asList("read:r","fault:ARRAY_BOUNDS")),"negative index stops expression");
        d=fixture();d.length=1;new ValueEvaluator<>(d).evaluate(parse("f(r[1],b)"));
        check(d.events.equals(Arrays.asList("read:r","fault:ARRAY_BOUNDS")),"upper index boundary stops expression");
        d=fixture();d.length=1;new ValueEvaluator<>(d).evaluate(parse("f(r[0],b)"));
        check(d.events.equals(Arrays.asList("read:r","slot","read:b","invoke:f")),"valid index completes call");
        d=fixture();new ValueEvaluator<>(d).evaluate(parse("f(new String[-1][g(a)],b)"));
        check(d.events.equals(Arrays.asList("read:a","invoke:g","fault:NEGATIVE_ARRAY_SIZE")),"all dimensions evaluated before negative check");
        d=fixture();d.length=1;new ValueEvaluator<>(d).evaluate(parse("r[0]=r=a"));
        check(d.events.equals(Arrays.asList("read:r","read:a","assign:r","write:receiver:0")),"capture old array before RHS rebind");
        d=fixture();d.length=1;new ValueEvaluator<>(d).evaluate(parse("r[0]=f(a)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:f","write:receiver:0")),"valid array write after RHS");
        d=fixture();d.nullness=ReferenceValue.Nullness.NULL;new ValueEvaluator<>(d).evaluate(parse("r[g(a)]=f(b)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:g","read:b","invoke:f","fault:NULL_ARRAY")),"null check after index and RHS");
        d=fixture();d.length=1;new ValueEvaluator<>(d).evaluate(parse("r[1]=f(a)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:f","fault:ARRAY_BOUNDS")),"bounds check after RHS");
        d=fixture();d.length=1;new ValueEvaluator<>(d).evaluate(parse("r[0]=r[1]"));
        check(d.events.equals(Arrays.asList("read:r","read:r","fault:ARRAY_BOUNDS")),"RHS fault prevents write");
        d=fixture();d.length=1;d.remaining=3;new ValueEvaluator<>(d).evaluate(parse("r[0]=f(a)"));
        check(d.stopped&&d.events.equals(Collections.singletonList("read:r")),"interrupted RHS never commits write");
        d=fixture();d.length=1;d.nullness=ReferenceValue.Nullness.NON_NULL;d.storeRelation=RuntimeTypeRelations.Relation.NO;
        new ValueEvaluator<>(d).evaluate(parse("r[0]=f(a)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:f","fault:ARRAY_STORE")),"store fault after RHS, no write");
        d=fixture();d.length=1;d.nullness=ReferenceValue.Nullness.NON_NULL;d.storeRelation=RuntimeTypeRelations.Relation.NO;
        new ValueEvaluator<>(d).evaluate(parse("r[1]=f(a)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:f","fault:ARRAY_BOUNDS")),"bounds precedes store fault");
        d=fixture();d.length=1;d.nullness=ReferenceValue.Nullness.NULL;d.storeRelation=RuntimeTypeRelations.Relation.NO;
        new ValueEvaluator<>(d).evaluate(parse("r[0]=f(a)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:f","fault:NULL_ARRAY")),"null precedes store fault");
        numeric=new NumericDomain();numeric.roots.put("x",2);new ValueEvaluator<>(numeric).evaluate(parse("f(x,x=3,x)"));
        check(numeric.last.facts.get(0).integer.lower==2&&numeric.last.facts.get(1).integer.lower==3&&numeric.last.facts.get(2).integer.lower==3,"captured scalar facts follow actual operand evaluation order");
        try{numeric.last.facts.clear();throw new AssertionError("mutable fact packet");}catch(UnsupportedOperationException expected){checks++;}
        d=fixture();d.fieldEnabled=true;new ValueEvaluator<>(d).evaluate(parse("r.field=(r=a)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","assign:r","field:receiver:field")),"field write captures original receiver");
        d=fixture();d.fieldEnabled=true;d.nullFieldReceiver=true;new ValueEvaluator<>(d).evaluate(parse("r.field=f(a)"));
        check(d.events.equals(Arrays.asList("read:r","read:a","invoke:f","fault:NULL_RECEIVER")),"null field receiver checked after RHS");
        d=fixture();d.fieldEnabled=true;d.remaining=3;new ValueEvaluator<>(d).evaluate(parse("r.field=f(a)"));
        check(d.stopped&&!d.events.contains("field:receiver:field"),"interrupted field RHS cannot publish a write");
        d=fixture();d.charArray=true;
        EvaluatedValue<DataOrigin> stored=new ValueEvaluator<>(d).evaluatePacket(parse("r[0]='A'"));
        check(IntegralSemantics.exact(stored.facts)==65,"array assignment preserves the domain's stored-value packet");
        check(d.events.equals(Arrays.asList("read:r","write:receiver:0")),"array assignment evaluates receiver and writes once");
        d=fixture();d.fieldEnabled=true;
        new ValueEvaluator<>(d).evaluate(parse("r.next.field=(r=a)"));
        check(d.events.equals(Arrays.asList("read:r","member:next","read:a","assign:r","field:receiver:field")),"field chain captures receiver before assignment");
        check(IntegralSemantics.exact(IntegralSemantics.convert("byte",IntegralSemantics.result(128)))==-128,"byte wrap");
        check(IntegralSemantics.exact(IntegralSemantics.convert("short",IntegralSemantics.result(32768)))==-32768,"short wrap");
        check(IntegralSemantics.exact(IntegralSemantics.convert("char",IntegralSemantics.result(-1)))==65535,"unsigned char wrap");
        check(IntegralSemantics.convert("byte",IntegralSemantics.result(new IntegralRange(127,128))).integer==null,"range crossing wrap remains unknown");
        check(IntegralSemantics.exact(ValueFacts.syntax(parse("'A'"),null))==65,"char literal numeric fact");
        check("byte".equals(IntegralSemantics.expressionType(parse("(byte)(x+1)"),n->"short",site->null,0)),"narrow primitive promotion and cast");
        check("byte".equals(IntegralSemantics.expressionType(parse("(byte)(x+1)"),n->"long",site->null,0)),"long arithmetic narrowing uses declared width");
        check("long".equals(IntegralSemantics.expressionType(parse("x+1"),n->"long",site->null,0)),"long binary promotion");
        check("int".equals(IntegralSemantics.expressionType(parse("1<<x"),n->"long",site->null,0)),"shift result width follows left operand");
        check(IntegralSemantics.exactLong(IntegralSemantics.calculate(Tree.Kind.PLUS,IntegralSemantics.resultLong(Long.MAX_VALUE),IntegralSemantics.result(1),"long"))==Long.MIN_VALUE,"long overflow wraps");
        check(IntegralSemantics.exact(IntegralSemantics.calculate(Tree.Kind.LEFT_SHIFT,IntegralSemantics.result(1),IntegralSemantics.resultLong(4294967297L),"int"))==2,"long shift distance low five bits");
        check(IntegralSemantics.exact(IntegralSemantics.convert("int",IntegralSemantics.resultLong(4294967297L)))==1,"long cast narrowing wraps");
        System.out.println("Common atomic evaluation checks: "+checks+" passed");
    }
}
