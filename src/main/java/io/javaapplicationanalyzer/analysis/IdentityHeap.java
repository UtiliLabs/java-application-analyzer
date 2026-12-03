package io.javaapplicationanalyzer.analysis;

import java.util.*;

/**
 * Allocation-indexed slot store. Values in slots refer to allocation IDs, not nested
 * copies of objects. A transaction is private to one path; its publication is an
 * immutable version. No analysis-global state or object-name keys.
 */
final class IdentityHeap<V> {
    interface Adapter<V> {
        Object identity(V value);
        Map<String,V> slots(V value); // null: not a heap allocation
        V body(V value); // optional response wrapper
        V descriptor(V value);
        V view(V descriptor, Map<String,V> slots);
        V wrap(V body);
        default boolean externalReference(V value){return false;}
        default boolean mayAliasExternal(V left,V right){return false;}
        // Values outside the allocation index may still be mutable external aliases.
        default boolean mutable(V value){return true;}
        default boolean externalAlias(V seed,V candidate){return seed==candidate; }
    }
    private static final int LIMIT = 4096;
    private final Adapter<V> adapter;
    IdentityHeap(Adapter<V> adapter){this.adapter=Objects.requireNonNull(adapter);}

    private static final class Ref<V> {
        final Object id;
        final V scalar;
        final boolean wrapped;
        Ref(Object id,V scalar,boolean wrapped){this.id=id;this.scalar=scalar;this.wrapped=wrapped;}
        boolean same(Ref<V> other){return other!=null&&id==other.id&&scalar==other.scalar&&wrapped==other.wrapped;}
    }
    private static final class Node<V> {
        final V descriptor;
        final Map<String,Ref<V>> slots;
        // Separate immutable facts keep the origin-only compatibility view free of null entries.
        final Map<String,ValueFacts> facts;
        final boolean contentsUnknown;
        // 외부 타입 사이의 공통 선언 슬롯은 현재 값이 미확정이 되어도 별칭 근거로 남는다.
        final Set<String> aliasSlots;
        // 관측한 슬롯만 버전을 갖는다. 토큰은 분석 사실이 아니므로 고정점 비교에서 제외한다.
        private Map<String,Object> observations;
        Node(V descriptor,Map<String,Ref<V>> slots,Map<String,ValueFacts> facts,boolean contentsUnknown,Set<String> aliasSlots){
            this.contentsUnknown=contentsUnknown;
            this.aliasSlots=aliasSlots;
            this.descriptor=descriptor;this.slots=Collections.unmodifiableMap(new LinkedHashMap<>(slots));
            this.facts=facts.isEmpty()?Collections.emptyMap():Collections.unmodifiableMap(new LinkedHashMap<>(facts));
        }
        /** 지연된 분기가 나중에 같은 저장 위치를 읽었는지 확인할 토큰을 발급한다. */
        synchronized Object observe(String slot){
            if(observations==null)observations=new HashMap<>();
            Object stamp=observations.get(slot);
            if(stamp==null&&observations.size()<LIMIT){
                stamp=new Object();
                observations.put(slot,stamp);
            }
            return stamp;
        }
        synchronized boolean observed(String slot){return observations!=null&&observations.containsKey(slot);}
        synchronized boolean matches(String slot,Object stamp){
            return stamp!=null&&observations!=null&&observations.get(slot)==stamp;
        }
        synchronized Node<V> write(String slot,Ref<V> value,ValueFacts fact,boolean assignment){
            Map<String,Ref<V>> next=new LinkedHashMap<>(slots);
            if(value==null)next.remove(slot);else next.put(slot,value);
            Map<String,ValueFacts> nextFacts=new LinkedHashMap<>(facts);
            if(ValueFacts.UNKNOWN.equals(fact))nextFacts.remove(slot);else nextFacts.put(slot,fact);
            Node<V> result=new Node<>(descriptor,next,nextFacts,contentsUnknown,aliasSlots);
            if(observations!=null){
                result.observations=new HashMap<>(observations);
                // 다른 슬롯의 변경과 경로별 사실 정제는 이전 피연산자 관측을 보존한다.
                if(assignment)result.observations.remove(slot);
            }
            return result;
        }
    }
    /** Bounded persistent allocation index. Normal writes publish only changed
     * nodes; periodic compaction bounds lookup depth and retained history. */
    private static final class Store<V> {
        private static final int MAX_DEPTH=32;
        final Store<V> parent;
        final Map<Object,Node<V>> delta;
        final int count,depth;
        Store(Map<Object,Node<V>> initial){this(null,initial,initial.size(),0);}
        private Store(Store<V> parent,Map<Object,Node<V>> delta,int count,int depth){
            this.parent=parent;this.delta=Collections.unmodifiableMap(new IdentityHashMap<>(delta));this.count=count;this.depth=depth;
        }
        Node<V> get(Object id){for(Store<V> current=this;current!=null;current=current.parent){Node<V> node=current.delta.get(id);if(node!=null)return node;}return null;}
        boolean containsKey(Object id){return get(id)!=null;}
        int size(){return count;}
        Map<Object,Node<V>> materialize(){
            Map<Object,Node<V>> all=new IdentityHashMap<>();Deque<Store<V>> chain=new ArrayDeque<>();
            for(Store<V> current=this;current!=null;current=current.parent)chain.push(current);
            while(!chain.isEmpty())all.putAll(chain.pop().delta);return all;
        }
        Store<V> update(Map<Object,Node<V>> changes){
            if(changes.isEmpty())return this;
            if(depth>=MAX_DEPTH){Map<Object,Node<V>> all=materialize();all.putAll(changes);return new Store<>(all);}
            int next=count;for(Object id:changes.keySet())if(!containsKey(id))next++;
            return new Store<>(this,changes,next,depth+1);
        }
    }
    /** 종료에서 전달하는 새 참조 그래프와 원천을 다시 추정할 수 없는 외부 참조를 보존한다. */
    static final class Transfer<V> {
        private final Map<Object,Node<V>> nodes;
        private final Set<V> invalidExternal;
        private Transfer(Map<Object,Node<V>> nodes,Set<V> invalidExternal){
            this.nodes=Collections.unmodifiableMap(new IdentityHashMap<>(nodes));
            Set<V> copy=Collections.newSetFromMap(new IdentityHashMap<V,Boolean>());
            copy.addAll(invalidExternal);
            this.invalidExternal=Collections.unmodifiableSet(copy);
        }
        static <V> Transfer<V> empty(){return new Transfer<>(Collections.emptyMap(),Collections.emptySet());}
        boolean isEmpty(){return nodes.isEmpty()&&invalidExternal.isEmpty();}
        boolean agrees(Transfer<V> other){
            if(nodes.size()!=other.nodes.size()||!invalidExternal.equals(other.invalidExternal))return false;
            for(Map.Entry<Object,Node<V>> entry:nodes.entrySet()){
                Node<V> left=entry.getValue(),right=other.nodes.get(entry.getKey());
                if(left==right)continue;
                if(right==null||left.descriptor!=right.descriptor||left.contentsUnknown!=right.contentsUnknown||!left.facts.equals(right.facts)||!left.slots.keySet().equals(right.slots.keySet()))return false;
                for(Map.Entry<String,Ref<V>> slot:left.slots.entrySet())if(!slot.getValue().same(right.slots.get(slot.getKey())))return false;
            }
            return true;
        }
    }
    static final class Write<V> {
        final Object id;
        final String slot;
        final V value;
        final ValueFacts facts;
        Write(Object id,String slot,V value){this(id,slot,value,ValueFacts.UNKNOWN);}
        Write(Object id,String slot,V value,ValueFacts facts){this.id=id;this.slot=slot;this.value=value;this.facts=ValueFacts.agree(Objects.requireNonNull(facts),facts);}
    }
    /** A path owns its roots and one immutable version. Forking shares the version;
     * only a write or a genuinely new allocation creates a new version. */
    final class Roots extends AbstractMap<String,V> {
        private final Map<String,Ref<V>> roots=new LinkedHashMap<>();
        private Version version;
        private boolean failed;
        Roots(Map<String,V> source){
            if(source instanceof IdentityHeap.Roots){
                Roots other=(Roots)source;
                if(other.owner()!=IdentityHeap.this)throw new IllegalArgumentException("heap domain mismatch");
                roots.putAll(other.roots);version=other.version;failed=other.failed;
            }else{
                Builder b=new Builder();
                for(Map.Entry<String,V> e:source.entrySet())roots.put(e.getKey(),b.reference(e.getValue(),true));
                b.drain(true);failed=b.failed;
                version=new Version(b.finish(),b.invalid);
                if(failed)roots.clear();
            }
        }
        private Roots(Version version,boolean failed){this.version=version;this.failed=failed;}
        /** A callee can see only explicitly bound roots, but shares the caller's allocation version. */
        Roots emptyScope(){return new Roots(version,failed);}
        void adopt(Roots child){if(child.owner()!=IdentityHeap.this)throw new IllegalArgumentException("heap domain mismatch");version=child.version;failed|=child.failed;if(failed)roots.clear();else pruneInvalidRoots();}
        private void pruneInvalidRoots(){roots.entrySet().removeIf(entry->version.invalidated(entry.getValue()));}
        private IdentityHeap<V> owner(){return IdentityHeap.this;}
        boolean failed(){return failed;}
        Object versionStamp(){return version;}
        int allocationCount(){return version.nodes.size();}
        int indexDepth(){return version.nodes.depth;}
        int indexDeltaSize(){return version.nodes.delta.size();}
        boolean owns(Object id){return version.nodes.containsKey(id);}
        /** Resolve the same allocation against the current path, not an older view. */
        V current(V value){
            if(value==null)return null;
            V body=adapter.body(value);
            boolean wrapped=body!=null&&adapter.slots(body)!=null;
            V target=wrapped?body:value;
            if(adapter.slots(target)==null)return invalidExternal(value,version.invalidExternal)?null:value;
            Object id=adapter.identity(target);
            if(version.invalid.contains(id))return null;
            return version.nodes.containsKey(id)?version.resolve(new Ref<>(id,null,wrapped)):value;
        }
        @Override public V get(Object key){Ref<V> ref=roots.get(key);return ref==null?null:version.resolve(ref);}
        @Override public boolean containsKey(Object key){return roots.containsKey(key);}
        @Override public int size(){return roots.size();}
        @Override public V put(String key,V value){
            V previous=get(key);
            if(failed)return previous;
            V body=value==null?null:adapter.body(value);
            boolean wrapped=body!=null&&adapter.slots(body)!=null;
            V target=wrapped?body:value;
            if(target==null||adapter.slots(target)==null){
                if(invalidExternal(value,version.invalidExternal))roots.remove(key);else roots.put(key,new Ref<>(null,value,false));return previous;
            }
            Object id=adapter.identity(target);
            if(version.invalid.contains(id)){roots.remove(key);return previous;}
            if(version.nodes.containsKey(id)){
                roots.put(key,new Ref<>(id,null,wrapped));return previous;
            }
            Builder b=new Builder(version);
            Ref<V> ref=b.reference(value,false);b.drain(false);
            if(b.failed){failed=true;roots.clear();return previous;}
            version=new Version(b.finish(),b.invalid,version.mayHaveFacts,version.escaped,version.invalidExternal);roots.put(key,ref);return previous;
        }
        @Override public V remove(Object key){V old=get(key);roots.remove(key);return old;}
        @Override public void clear(){roots.clear();}
        @Override public Set<Entry<String,V>> entrySet(){
            return new AbstractSet<Entry<String,V>>() {
                @Override public int size(){return roots.size();}
                @Override public Iterator<Entry<String,V>> iterator(){
                    final Iterator<String> names=new ArrayList<>(roots.keySet()).iterator();
                    return new Iterator<Entry<String,V>>() {
                        String current;boolean removable;
                        @Override public boolean hasNext(){return names.hasNext();}
                        @Override public Entry<String,V> next(){
                            current=names.next();removable=true;
                            final String key=current;
                            return new SimpleEntry<String,V>(key,Roots.this.get(key)){
                                @Override public V setValue(V value){V prior=Roots.this.put(key,value);super.setValue(value);return prior;}
                            };
                        }
                        @Override public void remove(){if(!removable)throw new IllegalStateException();Roots.this.remove(current);removable=false;}
                    };
                }
            };
        }
        /**
         * Unknown effects invalidate the connected allocation component. Tombstones
         * prevent a scope restore or delayed argument from importing an old view.
         * Unrelated components retain their slot values in the new version.
         */
        private Object allocationId(V value){
            if(value==null)return null;
            V body=adapter.body(value);
            V target=body!=null&&adapter.slots(body)!=null?body:value;
            return adapter.slots(target)==null?null:adapter.identity(target);
        }
        private Set<Object> allocationIds(Collection<V> values){
            Set<Object> ids=Collections.newSetFromMap(new IdentityHashMap<Object,Boolean>());
            for(V value:values){Object id=allocationId(value);if(id!=null)ids.add(id);}
            return ids;
        }
        /** 비교는 이미 평가된 두 할당 참조의 identity를 사용한다. 래퍼의 본문은 래퍼 자체의 참조가 아니다. */
        Boolean referenceEquality(V left,V right){
            if(failed||left==null||right==null||adapter.slots(left)==null||adapter.slots(right)==null)return null;
            Object a=adapter.identity(left),b=adapter.identity(right);
            if(!owns(a)||!owns(b))return null;
            if(a==b)return true;
            return adapter.externalReference(left)||adapter.externalReference(right)?null:false;
        }
        V currentAllocation(V value){return retainsIdentity(value)?current(value):null;}
        boolean writeValue(V object,String slot,V value,ValueFacts facts,java.util.function.Consumer<Write<V>> observed){
            Object id=allocationId(object);
            if(id==null||!retainsIdentity(object))return false;
            Write<V> direct=new Write<>(id,slot,value,facts);
            if(!adapter.externalReference(object)){
                if(!write(Collections.singletonList(direct)))return false;
                observed.accept(direct);
                return true;
            }
            // 실제 수신자는 갱신한다. 같은 객체일 수 있는 다른 바인딩은 두 슬롯 값의 공통 근거만 보존한다.
            Node<V> target=version.nodes.get(id);
            V assigned=current(value);
            List<Write<V>> writes=new ArrayList<>();writes.add(direct);
            for(Map.Entry<Object,Node<V>> entry:version.nodes.materialize().entrySet()){
                Node<V> peer=entry.getValue();
                if(entry.getKey()==id||!adapter.externalReference(peer.descriptor))continue;
                boolean knownSlot=peer.slots.containsKey(slot)||peer.facts.containsKey(slot);
                if((knownSlot||peer.observed(slot))&&(knownSlot||mayAlias(target,peer))){
                    EvaluatedValue<V> prior=slotPacket(entry.getKey(),slot);
                    writes.add(new Write<>(entry.getKey(),slot,prior.origin==assigned?assigned:null,ValueFacts.agree(prior.facts,facts)));
                }
            }
            // 펼치지 않은 참조는 스칼라처럼 보관된다. 수신자와 같은 객체일 수 있는 기존 복사본도 무효화한다.
            Transfer<V> references=new Transfer<>(Collections.emptyMap(),Collections.singleton(target.descriptor));
            if(!publish(references,writes))return false;
            for(Write<V> write:writes)observed.accept(write);
            return true;
        }
        V descriptor(Object id){Node<V> node=version.nodes.get(id);return node==null?null:node.descriptor;}
        boolean retainsIdentity(V value){Object id=allocationId(value);return !failed&&id!=null&&version.nodes.containsKey(id)&&!version.invalid.contains(id);}
        /** A container with unknown structure must not derive its length or
         * membership from the number of retained, individually known slots. */
        boolean contentsUnknown(Object id){Node<V> node=version.nodes.get(id);return failed||node==null||node.contentsUnknown;}
        /** Clear mutable contents without pretending that a call can reassign a
         * caller local. All affected registered allocations retain their identity
         * and fixed descriptors; only their slot origins and facts are forgotten.
         * New writes can therefore establish facts again in the current version. */
        void havocValues(Collection<V> values){
            if(failed)return;
            if(values.isEmpty()&&version.escaped.isEmpty())return;
            // 아직 지역 변수에 저장되지 않은 수신자·임시 인자도 같은 할당 그래프에서 추적한다.
            Builder input=new Builder(version);
            Deque<Object> pending=new ArrayDeque<>(version.escaped);
            Set<V> scalarSeeds=Collections.newSetFromMap(new IdentityHashMap<V,Boolean>());
            scalarSeeds.addAll(version.invalidExternal);
            List<V> untracked=new ArrayList<>();
            for(V value:values){
                if(value==null)continue;
                Object id=allocationId(value);
                if(id==null){
                    if(adapter.mutable(value)&&scalarSeeds.add(value))untracked.add(value);
                }else if(!version.invalid.contains(id)){
                    input.reference(value,false);
                    pending.addLast(id);
                }
            }
            input.drain(false);
            if(input.failed){failed=true;roots.clear();return;}
            Store<V> nodes=input.finish();
            Set<Object> affected=Collections.newSetFromMap(new IdentityHashMap<Object,Boolean>());
            Map<Object,Node<V>> changes=new IdentityHashMap<>();
            Map<Object,Node<V>> external=null;
            if(!untracked.isEmpty()){
                external=externalNodes(nodes);
                for(V seed:untracked)enqueueAliases(seed,external,affected,pending);
            }
            while(!pending.isEmpty()){
                Object id=pending.removeFirst();
                if(!affected.add(id))continue;
                Node<V> node=input.get(id);
                if(node==null){failed=true;roots.clear();return;}
                if(adapter.externalReference(node.descriptor)){
                    if(external==null)external=externalNodes(nodes);
                    for(Map.Entry<Object,Node<V>> candidate:external.entrySet())
                        if(!affected.contains(candidate.getKey())&&mayAlias(node,candidate.getValue()))pending.addLast(candidate.getKey());
                }
                // 외부 호출이 접근할 수 있는 방향으로만 순회한다. 역참조를 가진 부모는 그대로 둔다.
                for(Ref<V> ref:node.slots.values()){
                    if(ref.id!=null)pending.addLast(ref.id);
                    else if(ref.scalar!=null&&adapter.mutable(ref.scalar)&&scalarSeeds.add(ref.scalar)){
                        if(external==null)external=externalNodes(nodes);
                        enqueueAliases(ref.scalar,external,affected,pending);
                    }
                }
                changes.put(id,new Node<>(node.descriptor,Collections.emptyMap(),Collections.emptyMap(),true,node.aliasSlots));
            }
            if(nodes.size()+version.invalid.size()+scalarSeeds.size()>LIMIT){failed=true;roots.clear();return;}
            if(!changes.isEmpty()||scalarSeeds.size()!=version.invalidExternal.size())
                version=new Version(nodes.update(changes),version.invalid,true,affected,scalarSeeds);
            pruneInvalidRoots();
        }
        private Map<Object,Node<V>> externalNodes(Store<V> store){
            Map<Object,Node<V>> external=store.materialize();
            external.entrySet().removeIf(e->!adapter.externalReference(e.getValue().descriptor));
            return external;
        }
        /** 수집 한도 밖의 참조도 이미 등록된 요청 객체의 별칭일 수 있다. */
        private void enqueueAliases(V seed,Map<Object,Node<V>> external,Set<Object> affected,Deque<Object> pending){
            for(Map.Entry<Object,Node<V>> candidate:external.entrySet())
                if(!affected.contains(candidate.getKey())&&adapter.mayAliasExternal(seed,candidate.getValue().descriptor))pending.addLast(candidate.getKey());
        }
        private boolean mayAlias(Node<V> left,Node<V> right){
            return right.aliasSlots!=null&&(adapter.mayAliasExternal(left.descriptor,right.descriptor)
                    ||left.aliasSlots!=null&&(!Collections.disjoint(left.aliasSlots,right.aliasSlots)
                    ||!Collections.disjoint(left.aliasSlots,right.slots.keySet())
                    ||!Collections.disjoint(left.slots.keySet(),right.aliasSlots)
                    ||!Collections.disjoint(left.slots.keySet(),right.slots.keySet())));
        }
        private Set<Object> liveEscaped(Collection<Object> ids,Set<Object> invalid){
            Set<Object> escaped=Collections.newSetFromMap(new IdentityHashMap<Object,Boolean>());escaped.addAll(ids);escaped.removeAll(invalid);return escaped;
        }
        void invalidateValues(Collection<V> values){invalidate(allocationIds(values));}
        private Set<Object> connected(Collection<Object> ids){
            Map<Object,List<Object>> edges=new IdentityHashMap<>();
            for(Map.Entry<Object,Node<V>> entry:version.nodes.materialize().entrySet()){
                for(Ref<V> ref:entry.getValue().slots.values())if(ref.id!=null){
                    edges.computeIfAbsent(entry.getKey(),k->new ArrayList<>()).add(ref.id);
                    edges.computeIfAbsent(ref.id,k->new ArrayList<>()).add(entry.getKey());
                }
            }
            Set<Object> affected=Collections.newSetFromMap(new IdentityHashMap<Object,Boolean>());
            Deque<Object> pending=new ArrayDeque<>();
            for(Object id:ids)if(id!=null)pending.add(id);
            while(!pending.isEmpty()){
                Object id=pending.removeFirst();
                if(!affected.add(id))continue;
                pending.addAll(edges.getOrDefault(id,Collections.emptyList()));
            }
            return affected;
        }
        void invalidate(Collection<Object> ids){
            if(ids.isEmpty()||failed)return;
            Set<Object> invalid=connected(ids);invalid.addAll(version.invalid);
            if(invalid.size()==version.invalid.size())return;
            if(invalid.size()>LIMIT){failed=true;roots.clear();return;}
            Map<Object,Node<V>> live=version.nodes.materialize();
            for(Object id:invalid)live.remove(id);
            roots.entrySet().removeIf(entry->entry.getValue().id!=null&&invalid.contains(entry.getValue().id));
            version=new Version(new Store<>(live),invalid,version.mayHaveFacts,liveEscaped(version.escaped,invalid),version.invalidExternal);
        }
        /** Membership includes fact-only slots (e.g. an explicitly stored null).
         * A cleared/escaped container has no proven membership or size. */
        Set<String> knownSlots(Object id){
            if(contentsUnknown(id))return null;
            Node<V> node=version.nodes.get(id);Set<String> keys=new LinkedHashSet<>(node.slots.keySet());keys.addAll(node.facts.keySet());return Collections.unmodifiableSet(keys);
        }
        /** Read the origin and scalar/reference facts from the same authoritative version. */
        EvaluatedValue<V> slotPacket(Object id,String slot){
            if(failed||version.invalid.contains(id))return EvaluatedValue.unknown();
            Node<V> node=version.nodes.get(id);if(node==null)return EvaluatedValue.unknown();
            Ref<V> ref=node.slots.get(slot);V value=ref==null?null:version.resolve(ref);
            ValueFacts fact=node.facts.getOrDefault(slot,ValueFacts.UNKNOWN);
            if(ref!=null&&ref.id!=null&&value!=null&&fact==ValueFacts.UNKNOWN&&!adapter.externalReference(value))fact=new ValueFacts(false,null,ReferenceValue.NON_NULL,null);
            return new EvaluatedValue<>(value,fact);
        }
        /** 확인되지 않은 외부 수신자에 대한 쓰기는 같은 선언 슬롯의 이전 근거를 지운다. */
        boolean forgetExternalSlot(String slot){
            if(failed)return false;
            List<Write<V>> affected=new ArrayList<>();
            externalNodes(version.nodes).forEach((id,node)->{
                if(node.slots.containsKey(slot)||node.facts.containsKey(slot)||node.observed(slot))
                    affected.add(new Write<>(id,slot,null,ValueFacts.UNKNOWN));
            });
            return affected.isEmpty()||write(affected);
        }
        /** A slot observation belongs to a specific immutable allocation version.
         * Refine only that observation; this is not a Java heap write or a call effect. */
        Object slotStamp(Object id,String slot){
            Node<V> node=failed?null:version.nodes.get(id);
            return node==null?null:node.observe(slot);
        }
        boolean observedSlot(Object id,String slot,Object stamp){
            Node<V> node=failed?null:version.nodes.get(id);
            return node!=null&&node.matches(slot,stamp);
        }
        boolean refineSlot(Object id,String slot,Object stamp,ValueFacts facts){
            Node<V> node=version.nodes.get(id);
            if(!observedSlot(id,slot,stamp))return false;
            Map<Object,Node<V>> change=new IdentityHashMap<>();
            Ref<V> origin=facts.reference==ReferenceValue.NULL?null:node.slots.get(slot);
            change.put(id,node.write(slot,origin,facts,false));
            version=new Version(version.nodes.update(change),version.invalid,true,version.escaped,version.invalidExternal);
            return true;
        }
        /** An allocation and its initial packets become visible together, even
         * before assignment to a local root. Failed registration publishes neither. */
        boolean register(V allocation,Map<String,ValueFacts> facts){
            if(failed||allocation==null||adapter.slots(allocation)==null)return false;
            Object id=adapter.identity(allocation);if(version.nodes.containsKey(id)||version.invalid.contains(id))return false;
            Builder b=new Builder(version);b.reference(allocation,false);b.drain(false);
            if(b.failed||!b.contains(id))return false;
            Node<V> node=b.get(id);Map<String,ValueFacts> known=new LinkedHashMap<>();
            for(Map.Entry<String,ValueFacts> entry:facts.entrySet()){
                ValueFacts fact=ValueFacts.agree(entry.getValue(),entry.getValue());
                if(!ValueFacts.UNKNOWN.equals(fact))known.put(entry.getKey(),fact);
            }
            if(!known.isEmpty()){
                Set<String> shape=node.aliasSlots;
                if(shape!=null&&!shape.containsAll(known.keySet())){
                    Set<String> extended=new LinkedHashSet<>(shape);
                    extended.addAll(known.keySet());shape=Collections.unmodifiableSet(extended);
                }
                b.changes.put(id,new Node<>(node.descriptor,node.slots,known,false,shape));
            }
            version=new Version(b.finish(),b.invalid,version.mayHaveFacts||!known.isEmpty(),version.escaped,version.invalidExternal);return true;
        }
        /** Capture only the new allocation graph reachable from a return or a
         * published write. Existing caller nodes are covered by the write set. */
        Transfer<V> transferSince(Roots entry,Collection<V> escaped){
            if(failed||entry.failed||entry.owner()!=owner())return null;
            Map<Object,Node<V>> nodes=new IdentityHashMap<>();
            Deque<Object> pending=new ArrayDeque<>();
            for(V value:escaped){Object id=allocationId(value);if(id!=null)pending.add(id);}
            while(!pending.isEmpty()){
                Object id=pending.removeFirst();
                if(version.invalid.contains(id)||entry.version.invalid.contains(id))return null;
                if(entry.owns(id)||nodes.containsKey(id))continue;
                Node<V> node=version.nodes.get(id);
                if(node==null||nodes.size()>=LIMIT||version.escaped.contains(id))return null;
                nodes.put(id,node);
                for(Ref<V> ref:node.slots.values()){
                    if(ref.id!=null)pending.add(ref.id);
                    else if(invalidExternal(ref.scalar,version.invalidExternal))return null;
                }
            }
            Set<V> invalidated=Collections.newSetFromMap(new IdentityHashMap<V,Boolean>());
            for(V seed:version.invalidExternal)if(!entry.version.invalidExternal.contains(seed))invalidated.add(seed);
            return new Transfer<>(nodes,invalidated);
        }
        /** Stage the fresh graph and writes together. A failed transfer never
         * exposes new identities or partial slot writes to the caller. */
        boolean publish(Transfer<V> transfer,List<Write<V>> writes){
            if(failed||transfer==null)return false;
            if(transfer.isEmpty())return write(writes);
            Set<V> invalidExternal=Collections.newSetFromMap(new IdentityHashMap<V,Boolean>());
            invalidExternal.addAll(version.invalidExternal);
            invalidExternal.addAll(transfer.invalidExternal);
            if(version.nodes.size()+version.invalid.size()+invalidExternal.size()+transfer.nodes.size()>LIMIT)return false;
            for(Map.Entry<Object,Node<V>> entry:transfer.nodes.entrySet()){
                Object id=entry.getKey();if(owns(id)||version.invalid.contains(id))return false;
                for(Ref<V> ref:entry.getValue().slots.values()){
                    if(ref.id!=null){if(version.invalid.contains(ref.id)||!owns(ref.id)&&!transfer.nodes.containsKey(ref.id))return false;}
                    else if(invalidExternal(ref.scalar,invalidExternal))return false;
                }
            }
            Version staged=new Version(version.nodes.update(transfer.nodes),version.invalid,true,version.escaped,invalidExternal);
            Roots transaction=new Roots(staged,false);
            if(!transaction.write(writes))return false;
            version=transaction.version;pruneInvalidRoots();return true;
        }
        /** A path fixed point must include facts reachable through the root identities. */
        boolean sameSlotFacts(Roots other){
            if(failed!=other.failed)return false;
            if(version==other.version)return true;
            if(!version.escaped.equals(other.version.escaped)||!version.invalidExternal.equals(other.version.invalidExternal)||!version.invalid.equals(other.version.invalid))return false;
            // Origin-only slots and alias identity are part of the fixed point too.
            Set<Object> seen=Collections.newSetFromMap(new IdentityHashMap<Object,Boolean>());
            Deque<Object> pending=new ArrayDeque<>();for(Ref<V> ref:roots.values())if(ref.id!=null)pending.add(ref.id);
            for(Ref<V> ref:other.roots.values())if(ref.id!=null)pending.add(ref.id);
            pending.addAll(version.escaped);
            while(!pending.isEmpty()){
                Object id=pending.removeFirst();if(!seen.add(id))continue;
                Node<V> left=version.nodes.get(id),right=other.version.nodes.get(id);
                if(left==null||right==null)return false;
                if(left.contentsUnknown!=right.contentsUnknown||!Objects.equals(left.aliasSlots,right.aliasSlots)
                        ||!left.facts.equals(right.facts)||!left.slots.keySet().equals(right.slots.keySet()))return false;
                for(Map.Entry<String,Ref<V>> slot:left.slots.entrySet())if(!slot.getValue().same(right.slots.get(slot.getKey())))return false;
                for(Ref<V> ref:left.slots.values())if(ref.id!=null)pending.add(ref.id);
                for(Ref<V> ref:right.slots.values())if(ref.id!=null)pending.add(ref.id);
            }
            return true;
        }
        /** Validate the entire write set before publishing; failed transactions leave the version unchanged. */
        boolean write(List<Write<V>> writes){
            if(failed)return false;
            if(writes.isEmpty())return true;
            Builder b=new Builder(version);
            boolean changed=false,hasFacts=version.mayHaveFacts;
            for(Write<V> w:writes){
                if(!b.contains(w.id))return false;
                Ref<V> ref=w.value==null?null:b.reference(w.value,false);
                b.drain(false);
                if(b.failed)return false;
                Node<V> node=b.get(w.id);
                Ref<V> prior=node.slots.get(w.slot);
                boolean sameOrigin=ref==null?!node.slots.containsKey(w.slot):ref.same(prior);
                if(sameOrigin&&!node.observed(w.slot)&&w.facts.equals(node.facts.getOrDefault(w.slot,ValueFacts.UNKNOWN)))continue;
                b.changes.put(w.id,node.write(w.slot,ref,w.facts,true));changed=true;
                hasFacts|=!ValueFacts.UNKNOWN.equals(w.facts);
            }
            if(changed)version=new Version(b.finish(),b.invalid,hasFacts,version.escaped,version.invalidExternal);return true;
        }
    }
    Roots roots(Map<String,V> source){return new Roots(source);}

    private final class Builder {
        final IdentityHashMap<Object,Node<V>> changes=new IdentityHashMap<>();
        final Store<V> base;
        final Set<Object> invalid=Collections.newSetFromMap(new IdentityHashMap<Object,Boolean>());
        final int baseCount;
        final Set<V> invalidExternal;
        Builder(){base=new Store<>(Collections.emptyMap());baseCount=0;invalidExternal=Collections.emptySet();}
        Builder(Version prior){base=prior.nodes;invalid.addAll(prior.invalid);baseCount=prior.nodes.size()+prior.invalid.size()+prior.invalidExternal.size();invalidExternal=prior.invalidExternal;}
        Node<V> get(Object id){Node<V> value=changes.get(id);return value==null?base.get(id):value;}
        boolean contains(Object id){return get(id)!=null;}
        Store<V> finish(){return base.update(changes);}
        final IdentityHashMap<Object,V> seen=new IdentityHashMap<>();
        final Deque<V> pending=new ArrayDeque<>();
        boolean failed;
        Ref<V> reference(V value,boolean strict){
            if(value==null)return new Ref<>(null,null,false);
            V body=adapter.body(value);
            boolean wrapped=body!=null&&adapter.slots(body)!=null;
            V target=wrapped?body:value;
            if(adapter.slots(target)==null)return new Ref<>(null,invalidExternal(value,invalidExternal)?null:value,false);
            Object id=adapter.identity(target);
            if(invalid.contains(id)){failed=true;return new Ref<>(null,null,false);}
            if(!strict&&contains(id))return new Ref<>(id,null,wrapped);
            V prior=seen.get(id);
            if(prior==null){
                if(baseCount+seen.size()>=LIMIT){failed=true;return new Ref<>(null,null,false);}
                seen.put(id,target);pending.addLast(target);
            }else if(strict&&prior!=target&&adapter.slots(prior)!=adapter.slots(target)){
                // A path must have one authoritative state for an allocation.
                failed=true;
            }
            return new Ref<>(id,null,wrapped);
        }
        void drain(boolean strict){
            while(!failed&&!pending.isEmpty()){
                V v=pending.removeFirst();
                Map<String,Ref<V>> slots=new LinkedHashMap<>();
                for(Map.Entry<String,V> e:adapter.slots(v).entrySet())slots.put(e.getKey(),reference(e.getValue(),strict));
                Set<String> shape=adapter.externalReference(v)?Collections.unmodifiableSet(new LinkedHashSet<>(slots.keySet())):null;
                changes.put(adapter.identity(v),new Node<>(adapter.descriptor(v),slots,Collections.emptyMap(),false,shape));
            }
        }
    }
    /** External lineage is part of the path version, not a callee-local root.
     * A value copied into an immutable scalar before a mutation remains valid. */
    private boolean invalidExternal(V candidate,Collection<V> invalid){
        if(candidate==null||invalid.isEmpty()||!adapter.mutable(candidate))return false;
        for(V seed:invalid)if(adapter.externalAlias(seed,candidate))return true;
        return false;
    }
    private final class Version {
        final Store<V> nodes;
        final Set<Object> invalid,escaped;
        final Set<V> invalidExternal;
        final boolean mayHaveFacts;
        final Map<Object,V> views=new IdentityHashMap<>(), wrappedViews=new IdentityHashMap<>();
        // Ownership is transferred from a completed Builder; the builder is never reused.
        Version(Store<V> nodes,Set<Object> invalid){this(nodes,invalid,false,Collections.emptySet(),Collections.emptySet());}
        Version(Store<V> nodes,Set<Object> invalid,boolean mayHaveFacts,Set<Object> escaped,Set<V> invalidExternal){this.nodes=nodes;this.invalid=Collections.unmodifiableSet(invalid);this.mayHaveFacts=mayHaveFacts;this.escaped=Collections.unmodifiableSet(escaped);this.invalidExternal=Collections.unmodifiableSet(invalidExternal);}
        boolean invalidated(Ref<V> ref){return ref.id==null?IdentityHeap.this.invalidExternal(ref.scalar,invalidExternal):invalid.contains(ref.id)||!nodes.containsKey(ref.id);}
        synchronized V resolve(Ref<V> ref){
            if(invalidated(ref))return null;
            if(ref.id==null)return ref.scalar;
            V value=views.get(ref.id);
            if(value==null){
                Node<V> node=nodes.get(ref.id);
                value=adapter.view(node.descriptor,new SlotView(node.slots));
                views.put(ref.id,value);
            }
            if(!ref.wrapped)return value;
            V wrapped=wrappedViews.get(ref.id);
            if(wrapped==null){wrapped=adapter.wrap(value);wrappedViews.put(ref.id,wrapped);}
            return wrapped;
        }
        /** Lazily resolves edges in the same version, including cycles and shared children. */
        private final class SlotView extends AbstractMap<String,V> {
            final Map<String,Ref<V>> slots;
            SlotView(Map<String,Ref<V>> slots){this.slots=slots;}
            @Override public V get(Object key){Ref<V> ref=slots.get(key);return ref==null?null:resolve(ref);}
            @Override public boolean containsKey(Object key){return slots.containsKey(key);}
            @Override public int size(){return slots.size();}
            @Override public Set<Entry<String,V>> entrySet(){
                Set<Entry<String,V>> entries=new LinkedHashSet<>();
                for(Map.Entry<String,Ref<V>> e:slots.entrySet())entries.add(new SimpleImmutableEntry<>(e.getKey(),resolve(e.getValue())));
                return Collections.unmodifiableSet(entries);
            }
        }
    }
}
