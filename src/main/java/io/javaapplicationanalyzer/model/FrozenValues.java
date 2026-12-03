package io.javaapplicationanalyzer.model;
import java.util.*;
/** Immutable JSON-shaped values used at the analysis/publication boundary. */
public final class FrozenValues {
    private FrozenValues(){}
    public static <T> List<T> list(Collection<? extends T> value){return Collections.unmodifiableList(new ArrayList<>(value));}
    public static <T> Set<T> set(Collection<? extends T> value){return Collections.unmodifiableSet(new LinkedHashSet<>(value));}
    public static <K,V> Map<K,V> map(Map<K,V> value){return Collections.unmodifiableMap(new LinkedHashMap<>(value));}
    public static Map<String,Object> jsonMap(Map<?,?> value){Map<String,Object> out=new LinkedHashMap<>();for(Map.Entry<?,?> e:value.entrySet())out.put((String)e.getKey(),json(e.getValue()));return Collections.unmodifiableMap(out);}
    public static Object json(Object value){
        if(value instanceof Map)return jsonMap((Map<?,?>)value);
        if(value instanceof List){List<Object> out=new ArrayList<>();for(Object v:(List<?>)value)out.add(json(v));return Collections.unmodifiableList(out);}
        if(value instanceof Set){Set<Object> out=new LinkedHashSet<>();for(Object v:(Set<?>)value)out.add(json(v));return Collections.unmodifiableSet(out);}
        if(value==null||value instanceof String||value instanceof Boolean||value instanceof Number)return value;
        throw new IllegalArgumentException("Unsupported snapshot value type: "+value.getClass().getName());
    }
}
