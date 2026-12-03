package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** Per-entry bounded memo of proven call effects. Input objects are compared by
 * identity, so a new immutable heap view cannot reuse a stale result. */
final class ExactCallCache<V,E> {
    static final class Key<V> {
        final Object declaration,conditionTarget,heapVersion;
        final int depth;
        final Map<String,V> inputs;
        final CallInputFacts facts;
        final Set<String> active;
        Key(Object declaration,Object conditionTarget,Object heapVersion,int depth,Map<String,V> inputs,CallInputFacts facts,Set<String> active){
            this.declaration=declaration;this.conditionTarget=conditionTarget;this.heapVersion=Objects.requireNonNull(heapVersion);this.depth=depth;
            this.inputs=Collections.unmodifiableMap(new TreeMap<>(inputs));
            this.facts=Objects.requireNonNull(facts);
            this.active=Collections.unmodifiableSet(new TreeSet<>(active));
        }
        @Override public int hashCode(){
            int hash=Objects.hash(System.identityHashCode(declaration),System.identityHashCode(conditionTarget),System.identityHashCode(heapVersion),depth,facts,active);
            for(Map.Entry<String,V> entry:inputs.entrySet())hash=31*hash+Objects.hash(entry.getKey(),System.identityHashCode(entry.getValue()));
            return hash;
        }
        @Override public boolean equals(Object object){
            if(this==object)return true;if(!(object instanceof Key))return false;
            Key<?> other=(Key<?>)object;
            if(declaration!=other.declaration||conditionTarget!=other.conditionTarget||heapVersion!=other.heapVersion||depth!=other.depth||!facts.equals(other.facts)||!active.equals(other.active)||!inputs.keySet().equals(other.inputs.keySet()))return false;
            for(String name:inputs.keySet())if(inputs.get(name)!=other.inputs.get(name))return false;
            return true;
        }
    }
    static final class Summary<V,E> {
        final V result;
        final Boolean booleanResult;
        final ValueFacts returnFacts;
        final int steps;
        final List<E> effects;
        Summary(V result,Boolean booleanResult,int steps,List<E> effects){this(result,booleanResult,steps,effects,new ValueFacts(false,null,null,booleanResult));}
        Summary(V result,Boolean booleanResult,int steps,List<E> effects,ValueFacts returnFacts){this.returnFacts=Objects.requireNonNull(returnFacts);this.result=result;this.booleanResult=booleanResult;this.steps=steps;this.effects=Collections.unmodifiableList(new ArrayList<>(effects));}
    }
    private final Map<Key<V>,Summary<V,E>> cache=new LinkedHashMap<>();
    private final int limit;
    ExactCallCache(int limit){if(limit<1)throw new IllegalArgumentException("cache limit");this.limit=limit;}
    Summary<V,E> get(Key<V> key){return cache.get(key);}
    void save(Key<V> key,Summary<V,E> summary){if(cache.size()>=limit&&!cache.containsKey(key))return;cache.put(key,summary);}
}
