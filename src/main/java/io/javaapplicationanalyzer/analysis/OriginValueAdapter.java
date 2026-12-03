package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** Product-specific value adapter. Shared execution and effect algorithms do not
 * inspect privacy classifications, request wrappers or DataOrigin fields. */
final class OriginValueAdapter {
    private OriginValueAdapter(){}
    static final CallEffects<DataOrigin> EFFECTS=new CallEffects<>(v->v.identity,DataOrigin::heapFields,DataOrigin::same);
    static final IdentityHeap<DataOrigin> HEAP=new IdentityHeap<>(new IdentityHeap.Adapter<DataOrigin>(){
        public Object identity(DataOrigin value){return value.identity;}
        public Map<String,DataOrigin> slots(DataOrigin value){return value.heapFields();}
        public boolean externalReference(DataOrigin value){return value.externalObject();}
        public boolean mayAliasExternal(DataOrigin left,DataOrigin right){return left.structured&&TypeEnvironment.raw(left.type).equals(TypeEnvironment.raw(right.type));}
        public DataOrigin body(DataOrigin value){return value.entityBody;}
        public DataOrigin descriptor(DataOrigin value){return value.heapView(Collections.emptyMap());}
        public DataOrigin view(DataOrigin descriptor,Map<String,DataOrigin> slots){return descriptor.heapView(slots);}
        public DataOrigin wrap(DataOrigin body){return body.asEntity();}
        public boolean mutable(DataOrigin value){return !DataOrigin.scalarType(value.type);}
        public boolean externalAlias(DataOrigin seed,DataOrigin candidate){
            return related(seed,candidate)||seed.externalObject()&&mayAliasExternal(candidate,seed);
        }
    });
    static boolean related(DataOrigin a,DataOrigin b){
        return a!=null&&b!=null&&((a.heapFields()!=null||b.heapFields()!=null||a.localObject()||b.localObject())&&(containsIdentity(a,b.identity)||containsIdentity(b,a.identity))||
                a.identity==b.identity&&(a.path.equals(b.path)||a.path.startsWith(b.path+".")||b.path.startsWith(a.path+".")||a.path.startsWith(b.path+"[]")||b.path.startsWith(a.path+"[]")));
    }
    private static boolean containsIdentity(DataOrigin origin,Object identity){
        Deque<DataOrigin> pending=new ArrayDeque<>();pending.add(origin);
        Set<DataOrigin> seen=Collections.newSetFromMap(new IdentityHashMap<DataOrigin,Boolean>());
        while(!pending.isEmpty()){
            DataOrigin node=pending.removeFirst();if(!seen.add(node))continue;
            if(node.identity==identity||seen.size()>4096)return true;
            if(node.heapFields()!=null)for(DataOrigin child:node.heapFields().values())if(child!=null)pending.add(child);
            if(node.entityBody!=null)pending.add(node.entityBody);
        }
        return false;
    }
    static final FlowPath.ValueDomain<DataOrigin> DOMAIN=new FlowPath.ValueDomain<DataOrigin>(){
        public IdentityHeap<DataOrigin> heap(){return HEAP;}
        public CallEffects<DataOrigin> effects(){return EFFECTS;}
        public boolean equivalent(DataOrigin a,DataOrigin b){return DataOrigin.equivalent(a,b);}
        public boolean allocation(DataOrigin value){return value!=null&&value.localFields!=null;}
    };
    static FlowPath<DataOrigin> path(Map<String,DataOrigin> values,Map<String,String> receivers,String condition){return new FlowPath<>(DOMAIN,values,receivers,condition);}
}
