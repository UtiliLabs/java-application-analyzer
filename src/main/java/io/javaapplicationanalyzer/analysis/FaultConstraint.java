package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Exact partitions for already evaluated, unchanged primitive/reference bindings.
 * Unknown mutable or computed operands remain conservative; never replay syntax. */
final class FaultConstraint {
    private enum Kind { NULL, ZERO, BOUNDS }
    private final Kind kind;private final ExpressionTree operand;private final Integer length;private final boolean captured;private final Object revision;
    private final Slot slot;
    private static final class Slot {
        final Object identity,stamp;final String key,type;
        Slot(Object identity,Object stamp,String key,String type){this.identity=identity;this.stamp=stamp;this.key=key;this.type=type;}
    }
    private FaultConstraint(Kind kind,ExpressionTree operand,Integer length){this(kind,operand,length,false,null,null);}
    private FaultConstraint(Kind kind,ExpressionTree operand,Integer length,boolean captured,Object revision,Slot slot){this.kind=kind;this.operand=operand;this.length=length;this.captured=captured;this.revision=revision;this.slot=slot;}
    FaultConstraint capture(FlowPath<?> path){
        ExpressionTree direct=PathValueSemantics.unwrap(operand);
        if(path==null||!(direct instanceof IdentifierTree)||!path.locals.contains(direct.toString()))return this;
        return new FaultConstraint(kind,operand,length,true,path.bindingRevision(direct.toString()),null);
    }
    ExpressionTree operand(){return PathValueSemantics.unwrap(operand);}
    FaultConstraint captureSlot(FlowPath<?> path,Object identity,String key,String type){
        Object stamp=path.values.slotStamp(identity,key);
        return stamp==null?this:new FaultConstraint(kind,operand,length,true,null,new Slot(identity,stamp,key,type));
    }
    static FaultConstraint reference(ExpressionTree operand){return new FaultConstraint(Kind.NULL,operand,null);}
    static FaultConstraint divisor(ExpressionTree operand){return new FaultConstraint(Kind.ZERO,operand,null);}
    static FaultConstraint bounds(ExpressionTree operand,Integer length){return length==null?null:new FaultConstraint(Kind.BOUNDS,operand,length);}
    static final class Partition<V>{
        final List<FlowPath<V>> normal,failed;
        Partition(List<FlowPath<V>> normal,List<FlowPath<V>> failed){this.normal=normal;this.failed=failed;}
    }
    <V> Partition<V> split(FlowPath<V> path,String label){
        if(kind==Kind.NULL)return splitReference(path,label+" NORMAL",label+" THROW");
        if(slot!=null)return splitSlot(path,label);
        String name=stableBinding(path);
        if(name==null)return null;
        List<FlowPath<V>> normal=new ArrayList<>(),failed=new ArrayList<>();
        IntegralRange range=path.numbers.get(name);if(range==null)range=IntegralRange.bounds(path.receivers.get(name));if(range==null)return null;
        if(kind==Kind.ZERO){
            add(normal,path,label+" NONZERO",name,range.constrain(Tree.Kind.NOT_EQUAL_TO,0,true));
            add(failed,path,label+" ZERO",name,range.constrain(Tree.Kind.EQUAL_TO,0,true));
        }else{
            IntegralRange valid=range.constrain(Tree.Kind.GREATER_THAN_EQUAL,0,true);
            add(normal,path,label+" IN BOUNDS",name,valid==null?null:valid.constrain(Tree.Kind.LESS_THAN,length,true));
            add(failed,path,label+" NEGATIVE INDEX",name,range.constrain(Tree.Kind.LESS_THAN,0,true));
            add(failed,path,label+" HIGH INDEX",name,range.constrain(Tree.Kind.GREATER_THAN_EQUAL,length,true));
        }
        return new Partition<>(normal,failed);
    }
    private String stableBinding(FlowPath<?> path){
        ExpressionTree direct=operand();
        if(!(direct instanceof IdentifierTree))return null;
        String name=direct.toString();
        return path.locals.contains(name)&&(captured?path.bindingRevision(name)==revision:path.stableInputs.contains(name))?name:null;
    }
    /** null 비교와 역참조 예외가 같은 관측과 슬롯 버전을 사용한다. */
    <V> Partition<V> splitReference(FlowPath<V> path,String present,String absent){
        if(slot==null){
            String name=stableBinding(path);
            if(name==null||!path.receivers.containsKey(name)||RuntimeTypeRelations.primitive(path.receivers.get(name))
                    ||ReferenceValue.knownNullness(path.referenceFacts.get(name)))return null;
            FlowPath<V> nonNull=path.fork(present),nil=path.fork(absent);
            PathValueSemantics.refineReference(nonNull,name,false);PathValueSemantics.refineReference(nil,name,true);
            return new Partition<>(Collections.singletonList(nonNull),Collections.singletonList(nil));
        }
        if(RuntimeTypeRelations.primitive(slot.type)||!path.values.observedSlot(slot.identity,slot.key,slot.stamp))return null;
        ValueFacts old=path.values.slotPacket(slot.identity,slot.key).facts;
        if(ReferenceValue.knownNullness(old.reference))return null;
        List<FlowPath<V>> nonNull=new ArrayList<>(),nil=new ArrayList<>();
        addSlot(nonNull,path,present,new ValueFacts(false,old.integer,ReferenceValue.NON_NULL,old.flag,old.floating,old.exception,old.box,old.primitiveType));
        addSlot(nil,path,absent,new ValueFacts(false,null,ReferenceValue.NULL,null));
        return new Partition<>(nonNull,nil);
    }
    private <V> Partition<V> splitSlot(FlowPath<V> path,String label){
        // 참조를 언박싱된 기본 타입 슬롯으로 취급하면 안 된다.
        if(!RuntimeTypeRelations.primitive(slot.type))return null;
        if(!path.values.observedSlot(slot.identity,slot.key,slot.stamp))return null;
        ValueFacts old=path.values.slotPacket(slot.identity,slot.key).facts;
        IntegralRange range=old.integer==null?IntegralRange.bounds(slot.type):old.integer;
        if(range==null)return null;
        List<FlowPath<V>> normal=new ArrayList<>(),failed=new ArrayList<>();
        if(kind==Kind.ZERO){
            addSlotRange(normal,path,label+" NONZERO",old,range.constrain(Tree.Kind.NOT_EQUAL_TO,0,true));
            addSlotRange(failed,path,label+" ZERO",old,range.constrain(Tree.Kind.EQUAL_TO,0,true));
        }else{
            IntegralRange valid=range.constrain(Tree.Kind.GREATER_THAN_EQUAL,0,true);
            addSlotRange(normal,path,label+" IN BOUNDS",old,valid==null?null:valid.constrain(Tree.Kind.LESS_THAN,length,true));
            addSlotRange(failed,path,label+" NEGATIVE INDEX",old,range.constrain(Tree.Kind.LESS_THAN,0,true));
            addSlotRange(failed,path,label+" HIGH INDEX",old,range.constrain(Tree.Kind.GREATER_THAN_EQUAL,length,true));
        }
        return new Partition<>(normal,failed);
    }
    private <V> void addSlotRange(List<FlowPath<V>> out,FlowPath<V> path,String label,ValueFacts old,IntegralRange range){
        if(range!=null)addSlot(out,path,label,new ValueFacts(false,range,old.reference,old.flag,old.floating,old.exception,old.box,slot.type));
    }
    private <V> void addSlot(List<FlowPath<V>> out,FlowPath<V> path,String label,ValueFacts facts){
        FlowPath<V> next=path.fork(label);
        if(next.values.refineSlot(slot.identity,slot.key,slot.stamp,facts))out.add(next);
    }
    private static <V> void add(List<FlowPath<V>> out,FlowPath<V> path,String label,String name,IntegralRange range){
        if(range==null)return;FlowPath<V> next=path.fork(label);next.numbers.put(name,range);out.add(next);
    }
}
