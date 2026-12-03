package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** 전통 switch와 규칙형 switch의 리터럴 분기 선택을 공유한다.
 * 리터럴 경로만 계획하며 패턴/가드는 공통 patternCases로 전달한다. */
final class SwitchPlan {
    final int defaultIndex,nullIndex;
    final boolean nullableSelector;
    private final Map<Object,Integer> labels;
    private final List<Integer> nonNullCases;
    private final IntegralRange numericBounds;
    private final int[] groupOrdinals;
    private SwitchPlan(Map<Object,Integer> labels,List<Integer> nonNullCases,int defaultIndex,int nullIndex,boolean nullableSelector,
            IntegralRange numericBounds,int[] groupOrdinals){
        this.labels=labels;this.nonNullCases=nonNullCases;this.defaultIndex=defaultIndex;this.nullIndex=nullIndex;
        this.nullableSelector=nullableSelector;this.numericBounds=numericBounds;this.groupOrdinals=groupOrdinals;
    }

    private static List<? extends ExpressionTree> labels(CaseTree item){return item.getExpressions();}
    /** 값이 일치하는 리터럴과 정수 부호를 읽는다. null 라벨은 별도로 처리한다. */
    static Object literal(ExpressionTree tree){
        if(tree instanceof LiteralTree){Object value=((LiteralTree)tree).getValue();return value instanceof Character?(int)(Character)value:value;}
        Integer signed=IntegralRange.intConstant(tree);if(signed!=null)return signed;
        return null;
    }
    private static boolean allowedLabel(Object value,String type){
        if(type.equals("String")||type.equals("java.lang.String"))return value instanceof String;
        if(!(value instanceof Integer))return false;int number=(Integer)value;
        if(type.equals("byte"))return number>=Byte.MIN_VALUE&&number<=Byte.MAX_VALUE;
        if(type.equals("short"))return number>=Short.MIN_VALUE&&number<=Short.MAX_VALUE;
        if(type.equals("char"))return number>=Character.MIN_VALUE&&number<=Character.MAX_VALUE;
        return type.equals("int");
    }
    /** 선택자를 평가하기 전에 선언 타입과 전체 라벨을 검증한다. */
    static SwitchPlan plan(List<? extends CaseTree> cases,String declared,boolean requireDefault){
        String type=ScalarConversion.numericPrimitive(declared);
        if(!Arrays.asList("byte","short","int","char","java.lang.String").contains(type)||cases.isEmpty()||cases.size()>64)return null;
        Map<Object,Integer> labelsByValue=new HashMap<>();
        int defaultIndex=-1,nullIndex=-1;
        boolean nullable="java.lang.String".equals(type)||ScalarConversion.primitive(declared)!=null;
        Set<Integer> nonNullCases=new LinkedHashSet<>();
        for(int i=0;i<cases.size();i++){
            CaseTree item=cases.get(i);if(item.getGuard()!=null)return null;List<? extends ExpressionTree> labels=labels(item);if(labels==null)return null;
            if(item.isDefault()){
                if(defaultIndex>=0||!labels.isEmpty()&&(labels.size()!=1||labels.get(0).getKind()!=Tree.Kind.NULL_LITERAL))return null;
                defaultIndex=i;
                nonNullCases.add(i);
            }else if(labels.isEmpty())return null;
            for(ExpressionTree label:labels){
                if(label.getKind()==Tree.Kind.NULL_LITERAL){
                    if(!nullable||nullIndex>=0||labels.size()!=1)return null;
                    nullIndex=i;
                    continue;
                }
                Object value=literal(label);
                if(!allowedLabel(value,type)||labelsByValue.putIfAbsent(value,i)!=null||labelsByValue.size()>64)return null;
                nonNullCases.add(i);
            }
        }
        if(requireDefault&&defaultIndex<0)return null;
        // Java 8의 연속 빈 case와 최신 문법의 다중 라벨은 하나의 동일 본문이다.
        // 분기 중복 및 실행 JDK별 가짜 경로 증가를 방지한다.
        int[] group=new int[cases.size()],ordinals=new int[cases.size()];
        for(int i=cases.size()-1;i>=0;i--){List<? extends StatementTree> statements=cases.get(i).getStatements();
            if(statements!=null&&statements.isEmpty()&&i+1<cases.size())group[i]=group[i+1];else group[i]=i;
        }
        int ordinal=0;for(int i=0;i<cases.size();i++)if(group[i]==i)ordinals[i]=++ordinal;
        labelsByValue.replaceAll((value,index)->group[index]);
        Set<Integer> grouped=new LinkedHashSet<>();for(int i:nonNullCases)grouped.add(group[i]);
        return new SwitchPlan(labelsByValue,new ArrayList<>(grouped),defaultIndex<0?-1:group[defaultIndex],
                nullIndex<0?-1:group[nullIndex],nullable,IntegralRange.bounds(type),ordinals);
    }
    List<Integer> select(Object known){
        if(known!=null)return Collections.singletonList(labels.getOrDefault(known,defaultIndex));
        if(defaultIndex>=0)return nonNullCases;
        List<Integer> alternatives=new ArrayList<>(nonNullCases);
        alternatives.add(-1);
        return alternatives;
    }
    boolean numeric(){return numericBounds!=null;}

    /** 같은 본문으로 묶인 여러 라벨은 가능한 최솟값과 최댓값을 보존한다. */
    IntegralRange refine(int index,IntegralRange input){
        IntegralRange range=input==null?numericBounds:numericBounds.intersect(input);
        if(range==null)return null;
        if(index<0||index==defaultIndex){
            for(Map.Entry<Object,Integer> label:labels.entrySet())if(label.getValue()!=index){
                range=range.constrain(Tree.Kind.NOT_EQUAL_TO,(Integer)label.getKey(),true);
                if(range==null)return null;
            }
            return range;
        }
        long lower=Long.MAX_VALUE,upper=Long.MIN_VALUE;
        for(Map.Entry<Object,Integer> label:labels.entrySet())if(label.getValue()==index&&range.contains((Integer)label.getKey())){
            long value=(Integer)label.getKey();lower=Math.min(lower,value);upper=Math.max(upper,value);
        }
        return lower<=upper?range.intersect(new IntegralRange(lower,upper)):null;
    }
    String condition(String location,int index){return "SWITCH "+location+" "+(index==defaultIndex?"DEFAULT":"CASE #"+groupOrdinals[index]);}
}
