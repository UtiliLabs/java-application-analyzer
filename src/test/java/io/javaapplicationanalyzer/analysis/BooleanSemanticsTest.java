package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Expected values from native Java boolean operations, not the interpreter. */
public final class BooleanSemanticsTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    private static ExpressionTree parse(String expression)throws Exception{
        ClassTree type=(ClassTree)ParserAdapter.parse("class T { boolean f(){return "+expression+";} }").getTypeDecls().get(0);
        return ((ReturnTree)((MethodTree)type.getMembers().get(0)).getBody().getStatements().get(0)).getExpression();
    }
    public static void main(String[] args)throws Exception{
        List<String> names=Arrays.asList("a","b","c","d","e","f");Set<String> stable=new HashSet<>(names);
        ExpressionTree complex=parse("(a && !b || c) && (d || e && !f)"),different=parse("!a || b && c || d && !e && f"),tautology=parse("a || !a"),contradiction=parse("a && !a"),correlation=parse("(a || b) && (!a || !b)"),unknown=parse("a && external()"),falseShort=parse("false && external()");
        BooleanPathDomain all=BooleanPathDomain.create(stable,Collections.emptyMap());
        for(int bits=0;bits<64;bits++){
            Map<String,Boolean> facts=new HashMap<>();for(int i=0;i<6;i++)facts.put(names.get(i),(bits&(1<<i))!=0);
            boolean a=facts.get("a"),b=facts.get("b"),c=facts.get("c"),d=facts.get("d"),e=facts.get("e"),f=facts.get("f");
            BooleanPathDomain one=BooleanPathDomain.create(stable,facts);
            check(Boolean.valueOf((a&&!b||c)&&(d||e&&!f)).equals(one.value(complex)),"native Java complex "+bits);
            check(Boolean.valueOf(!a||b&&c||d&&!e&&f).equals(one.value(different)),"native Java different "+bits);
            check(Boolean.valueOf(a!=b).equals(one.value(correlation)),"native Java correlation "+bits);
            Map<String,Boolean> common=new HashMap<>();one.commonInto(common);check(common.equals(facts),"all fixed variables "+bits);
        }
        check(Boolean.TRUE.equals(all.value(tautology)),"tautology");check(Boolean.FALSE.equals(all.value(contradiction)),"contradiction");
        BooleanPathDomain choice=all.restrict(correlation,true).restrict("a",true);
        check(Boolean.FALSE.equals(choice.value(parse("b"))),"correlation retained after restrict");
        check(choice.restrict("b",true).empty(),"infeasible successor");check(all.value(parse("a"))==null,"immutable parent");
        check(all.restrict(unknown,true)==all,"unknown expression never prunes");check(all.value(unknown)==null,"unknown expression never false");
        check(Boolean.FALSE.equals(BooleanSemantics.booleanConstant(falseShort)),"short-circuit constant");
        check(BooleanSemantics.conditionValue(tautology,stable,Collections.emptyMap(),all.restrict(contradiction,true))==null,"infeasible domain never yields fact");
        stable.add("g");check(BooleanPathDomain.create(stable,Collections.emptyMap())==null,"bounded global domain");
        check(Boolean.TRUE.equals(BooleanSemantics.conditionValue(tautology,stable,Collections.emptyMap(),null)),"bounded local domain fallback");
        Map<String,Boolean> facts=new HashMap<>();BooleanSemantics.constrainBoolean(parse("a && !b"),true,stable,facts,0);check(facts.size()==2&&Boolean.TRUE.equals(facts.get("a"))&&Boolean.FALSE.equals(facts.get("b")),"local common facts");
        facts.clear();BooleanSemantics.constrainBoolean(parse("a && !a"),true,stable,facts,0);check(facts.isEmpty(),"contradiction not certified");
        check(BooleanSemantics.conditionValue(parse("a && b && c && d && e && f && g"),stable,Collections.emptyMap(),null)==null,"oversized formula unresolved");
        check(BooleanSemantics.flagRef(parse("!((!a))")).name.equals("a")&&!BooleanSemantics.flagRef(parse("!((!a))")).inverted,"typed identifier with even negation");
        for(boolean l:new boolean[]{false,true})for(boolean r:new boolean[]{false,true}){
            ValueFacts a=BooleanSemantics.result(l),b=BooleanSemantics.result(r);
            check(Boolean.valueOf(l&r).equals(BooleanSemantics.calculate(Tree.Kind.AND,a,b).flag),"eager AND truth table");
            check(Boolean.valueOf(l|r).equals(BooleanSemantics.calculate(Tree.Kind.OR,a,b).flag),"eager OR truth table");
            check(Boolean.valueOf(l^r).equals(BooleanSemantics.calculate(Tree.Kind.XOR,a,b).flag),"eager XOR truth table");
        }
        check(BooleanSemantics.calculate(Tree.Kind.XOR,BooleanSemantics.result(true),BooleanSemantics.result(null)).flag==null,"unknown XOR remains unknown");
        ValueFacts nil=new ValueFacts(false,null,ReferenceValue.NULL,null);
        check(ValueFacts.comparison(Tree.Kind.EQUAL_TO,ValueFacts.NULLABLE_REFERENCE,nil).flag==null
                &&ValueFacts.comparison(Tree.Kind.NOT_EQUAL_TO,nil,ValueFacts.NULLABLE_REFERENCE).flag==null,
                "stored input reference does not prove either null outcome");
        check(BooleanSemantics.expression(parse("a & b"),n->"boolean",e->null,0),"primitive boolean expression");
        check(!BooleanSemantics.expression(parse("a & b"),n->"int",e->null,0),"integer bitwise expression not boolean");
        check(!BooleanSemantics.expression(parse("a & b"),n->"Boolean",e->null,0),"boxed boolean not inferred");
        check(BooleanSemantics.update(parse("a &= true"),n->"boolean",e->null,0),"AND assignment kind and primitive type");
        check(BooleanSemantics.update(parse("a |= true"),n->"boolean",e->null,0),"OR assignment kind and primitive type");
        check(BooleanSemantics.update(parse("a ^= true"),n->"boolean",e->null,0),"XOR assignment kind and primitive type");
        check(!BooleanSemantics.update(parse("a ^= true"),n->"Boolean",e->null,0),"boxed update not inferred");
        check(IntegralSemantics.update(parse("a >>= 2"),n->"int"),"signed shift assignment parser kind");
        System.out.println("Common boolean semantics checks: "+checks+" passed");
    }
}
