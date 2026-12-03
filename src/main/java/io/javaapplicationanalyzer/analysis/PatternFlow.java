package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.ExpressionFlow.ConditionPath;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** instanceof와 switch가 공유하는 패턴 분기·지역 바인딩·레코드 슬롯 의미. */
final class PatternFlow<V> {
    interface Domain<V> {
        String lexicalType(String syntax);
        String scalarType(String type);
        String staticType(ExpressionTree expression,FlowPath<V> path);
        String valueType(V value);
        boolean compatible(String target,String source);
        boolean compatibleValue(String target,V value);
        boolean standardString(String type);
        boolean finalScalar(String type);
        ObjectLayoutIndex.Layout recordLayout(V value);
        ObjectLayoutIndex.Layout recordLayout(String type);
        boolean mayMatchRecord(String source,String type);
        Object identity(V value);
        boolean directAccessor(V value,ObjectLayoutIndex.Slot slot);
        Set<Object> nullPointer();
        String location(Tree site);
        void diagnostic(Tree site,String message);
    }

    private final Domain<V> domain;

    PatternFlow(Domain<V> domain){this.domain=domain;}

    /** 지원되는 표준 String guard만 식별한다. 나머지 호출은 일반 호출 실행에 맡긴다. */
    String stringGuard(MethodInvocationTree call,FlowPath<V> path){
        if(!call.getArguments().isEmpty()||!(call.getMethodSelect() instanceof MemberSelectTree))return null;
        MemberSelectTree member=(MemberSelectTree)call.getMethodSelect();
        if(!member.getIdentifier().equals("isEmpty")||!(member.getExpression() instanceof IdentifierTree))return null;
        String name=((IdentifierTree)member.getExpression()).getName();
        return path.patternBindings.containsKey(name)&&domain.standardString(path.receivers.get(name))?name:null;
    }

    /** 하나의 조건 평가에서 정상 선택지와 예외 종료를 각각 한 번 생성한다. */
    List<ConditionPath<FlowPath<V>>> condition(ExpressionTree expression,FlowPath<V> input,String guard){
        List<ConditionPath<FlowPath<V>>> out=new ArrayList<>();
        String location=domain.location(expression);
        if(guard!=null){
            ReferenceValue reference=input.referenceFacts.get(guard);
            if(reference==ReferenceValue.NULL||reference==null&&input.values.get(guard)!=null){
                FlowPath<V> abrupt=input.fork("PATTERN GUARD NULL "+location);
                PathValueSemantics.refineReference(abrupt,guard,true);
                abrupt.completion=FlowCompletion.thrown(domain.nullPointer());
                out.add(new ConditionPath<>(abrupt,false));
            }
            if(reference==ReferenceValue.NULL)return out;
            if(reference!=null&&reference.nullness==ReferenceValue.Nullness.NON_NULL||input.values.get(guard)!=null){
                for(boolean truth:new boolean[]{true,false}){
                    FlowPath<V> branch=input.fork("PATTERN GUARD "+location+(truth?" TRUE":" FALSE"));
                    PathValueSemantics.refineReference(branch,guard,false);
                    out.add(new ConditionPath<>(branch,truth));
                }
                return out;
            }
        }else if(expression instanceof InstanceOfTree){
            InstanceOfTree test=(InstanceOfTree)expression;
            ExpressionTree operand=PathValueSemantics.unwrap(test.getExpression());
            Tree pattern=test.getPattern();
            ReferenceValue fact=PathValueSemantics.referenceFact(operand,input);
            boolean nil=fact!=null&&fact.nullness==ReferenceValue.Nullness.NULL;
            String local=operand instanceof IdentifierTree?((IdentifierTree)operand).getName():null;
            V value=local==null?null:input.values.get(local);
            if(pattern instanceof RecordPatternTree){
                if(nil)return Collections.singletonList(new ConditionPath<>(input.fork("RECORD PATTERN NULL"),false));
                if(local!=null){
                    FlowPath<V> matched=input.fork("RECORD PATTERN "+location+" TRUE");
                    Boolean result=bindRecord((RecordPatternTree)pattern,value,matched,0);
                    if(result!=null){
                        if(result&&input.locals.contains(local))PathValueSemantics.refineReference(matched,local,false);
                        return Collections.singletonList(new ConditionPath<>(result?matched:input.fork("RECORD PATTERN FALSE "+location),result));
                    }
                    RecordPatternTree record=(RecordPatternTree)pattern;
                    String recordType=domain.lexicalType(record.getType().toString());
                    if(value==null&&domain.mayMatchRecord(domain.staticType(operand,input),recordType)
                            &&bindAbstractRecord(record,recordType,matched)){
                        if(input.locals.contains(local))PathValueSemantics.refineReference(matched,local,false);
                        out.add(new ConditionPath<>(matched,true));
                        if(fact==null||fact.nullness!=ReferenceValue.Nullness.NON_NULL||!domain.compatible(recordType,domain.staticType(operand,input)))
                            out.add(new ConditionPath<>(input.fork("RECORD PATTERN FALSE "+location),false));
                        return out;
                    }
                }
            }else if(pattern instanceof TypePatternTree&&(local!=null||operand instanceof LiteralTree)){
                TypePatternTree binding=(TypePatternTree)pattern;
                String type=domain.lexicalType(binding.getType().toString());
                String actual=fact!=null&&fact.exactType!=null?fact.exactType:value==null?domain.staticType(operand,input):domain.valueType(value);
                boolean exactScalar=domain.finalScalar(actual)&&domain.finalScalar(type);
                boolean same=exactScalar&&domain.compatible(type,actual);
                if(!nil&&(!exactScalar||same)){
                    FlowPath<V> matched=input.fork("PATTERN "+location+" TRUE");
                    if(!bindType(binding,type,value,matched)){
                        matched.abort();domain.diagnostic(pattern,"패턴 변수 선언 충돌");
                    }else{
                        if(local!=null&&input.locals.contains(local))PathValueSemantics.refineReference(matched,local,false);
                        if(value!=null&&!matched.values.containsKey(binding.getName()))domain.diagnostic(pattern,"패턴 원천 타입 관계 미해결");
                    }
                    out.add(new ConditionPath<>(matched,true));
                }
                if(!same||fact==null||fact.nullness!=ReferenceValue.Nullness.NON_NULL)
                    out.add(new ConditionPath<>(input.fork("PATTERN "+location+" FALSE"),false));
                return out;
            }
        }
        FlowPath<V> stopped=input.fork("PATTERN UNRESOLVED");
        stopped.abort();domain.diagnostic(expression,"패턴 조건 또는 guard 의미 미해결");
        return Collections.singletonList(new ConditionPath<>(stopped,false));
    }

    /** switch에서 일치가 확정된 패턴만 선택된 경로에 바인딩한다. */
    Boolean select(ExpressionTree label,V value,String exact,FlowPath<V> path){
        if(label instanceof RecordPatternTree)return bindRecord((RecordPatternTree)label,value,path,0);
        TypePatternTree pattern=(TypePatternTree)label;
        String type=domain.lexicalType(pattern.getType().toString());
        if(exact!=null){
            if(domain.standardString(type)&&exact.equals("java.lang.String"))return bindType(pattern,type,value,path)?Boolean.TRUE:null;
            return domain.finalScalar(type)?Boolean.FALSE:null;
        }
        if(value!=null&&domain.compatibleValue(type,value))return bindType(pattern,type,value,path)?Boolean.TRUE:null;
        return value!=null&&domain.finalScalar(type)&&domain.finalScalar(domain.valueType(value))?Boolean.FALSE:null;
    }

    private boolean bindType(TypePatternTree pattern,String type,V value,FlowPath<V> path){
        V compatible=value!=null&&domain.compatibleValue(type,value)?value:null;
        ReferenceValue reference=domain.standardString(type)?ReferenceValue.STRING:ReferenceValue.NON_NULL;
        return PatternScope.bind(path,pattern,type,new EvaluatedValue<>(compatible,new ValueFacts(false,null,reference,null)));
    }

    /** 소유 객체가 없는 입력에는 자동 접근자의 선언에서 확정되는 값 범위만 바인딩한다. */
    private boolean bindAbstractRecord(RecordPatternTree pattern,String type,FlowPath<V> path){
        ObjectLayoutIndex.Layout layout=domain.recordLayout(type);
        if(layout==null||layout.owner.c.getKind()!=Tree.Kind.RECORD||pattern.getType() instanceof ParameterizedTypeTree
                ||layout.components.size()!=pattern.getPatterns().size()||layout.components.size()>32)return false;
        for(int i=0;i<layout.components.size();i++){
            ObjectLayoutIndex.Slot field=layout.components.get(i);
            ObjectLayoutIndex.Accessor accessor=layout.getters.get(field.name);
            Tree component=pattern.getPatterns().get(i);
            if(accessor==null||accessor.method!=null||accessor.slot!=field||!(component instanceof TypePatternTree))return false;
            TypePatternTree binding=(TypePatternTree)component;
            String declared="var".equals(binding.getType().toString())?field.type:domain.lexicalType(binding.getType().toString());
            if(declared==null||!domain.compatible(declared,field.type))return false;
            String scalar=domain.scalarType(declared);
            String stored=scalar==null?declared:scalar;
            if(!RuntimeTypeRelations.primitive(stored)&&!"var".equals(binding.getType().toString()))return false;
            ValueFacts facts=new ValueFacts(false,IntegralRange.bounds(stored),null,null).typed(stored);
            if(!PatternScope.bind(path,binding,stored,new EvaluatedValue<>(null,facts)))return false;
        }
        return true;
    }

    /** 소유 Heap에서 선언 슬롯을 같은 순서로 읽으며 실패한 후보 경로의 바인딩은 폐기한다. */
    private Boolean bindRecord(RecordPatternTree pattern,V object,FlowPath<V> path,int depth){
        if(depth>8||object==null||pattern.getType() instanceof ParameterizedTypeTree)return null;
        object=path.values.current(object);
        if(object==null)return null;
        Object identity=domain.identity(object);
        if(identity==null||!path.values.owns(identity))return null;
        String type=domain.lexicalType(pattern.getType().toString());
        if(!domain.compatibleValue(type,object))return null;
        ObjectLayoutIndex.Layout layout=domain.recordLayout(object);
        if(layout==null||layout.owner.c.getKind()!=Tree.Kind.RECORD)return null;
        List<ObjectLayoutIndex.Slot> fields=layout.components;
        if(fields.size()!=pattern.getPatterns().size()||fields.size()>32)return null;
        for(int i=0;i<fields.size();i++){
            ObjectLayoutIndex.Slot field=fields.get(i);
            if(!domain.directAccessor(object,field))return null;
            EvaluatedValue<V> packet=path.values.slotPacket(identity,field.key);
            Tree component=pattern.getPatterns().get(i);
            if(component instanceof RecordPatternTree){
                if(packet.facts.reference==ReferenceValue.NULL)return false;
                Boolean nested=bindRecord((RecordPatternTree)component,packet.origin,path,depth+1);
                if(!Boolean.TRUE.equals(nested))return nested;
            }else if(component instanceof TypePatternTree){
                TypePatternTree binding=(TypePatternTree)component;
                String syntax=binding.getType().toString();
                String declared=syntax.equals("var")?field.type:domain.lexicalType(syntax);
                if(!domain.compatible(declared,field.type)||packet.origin!=null&&!domain.compatibleValue(declared,packet.origin)
                        ||!PatternScope.bind(path,binding,domain.scalarType(declared),packet))return null;
            }else return null;
        }
        return true;
    }
}
