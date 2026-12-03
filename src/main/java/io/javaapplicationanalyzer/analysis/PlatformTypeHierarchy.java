package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** Java 8 platform declaration edges used by the shared type engine. No class
 * loading or inspection of the analyzed application's runtime is performed.
 * The catalog is intentionally restricted to supported platform declarations. */
final class PlatformTypeHierarchy {
    private static final class Declaration {
        final int arity;
        final List<String> parents;
        Declaration(int arity,String... parents){this.arity=arity;this.parents=Arrays.asList(parents);}
    }
    private static final Map<String,String> EXCEPTION_PARENTS=exceptions();
    private static final Map<String,Declaration> TYPES=build();
    private PlatformTypeHierarchy(){}
    private static void add(Map<String,Declaration> map,String name,int arity,String... parents){map.put(name,new Declaration(arity,parents));}
    private static Map<String,Declaration> build(){
        Map<String,Declaration> m=new LinkedHashMap<>();
        String object="java.lang.Object", serial="java.io.Serializable", clone="java.lang.Cloneable";
        add(m,object,0);
        for(String n:Arrays.asList(clone,serial,"java.lang.CharSequence"))add(m,n,0,object);
        add(m,"java.lang.Comparable",1,object);
        add(m,"java.lang.Number",0,object,serial);
        add(m,"java.lang.String",0,object,"java.lang.CharSequence","java.lang.Comparable<java.lang.String>",serial);
        for(String n:Arrays.asList("Byte","Short","Integer","Long","Float","Double","Boolean","Character")){
            String type="java.lang."+n;
            add(m,type,0,n.equals("Boolean")||n.equals("Character")?object:"java.lang.Number",serial,"java.lang.Comparable<"+type+">");
        }
        for(String n:Arrays.asList("java.math.BigDecimal","java.math.BigInteger"))add(m,n,0,"java.lang.Number",serial,"java.lang.Comparable<"+n+">");
        add(m,"java.lang.Iterable",1,object);
        add(m,"java.util.Collection",1,"java.lang.Iterable<$0>");
        add(m,"java.util.List",1,"java.util.Collection<$0>");
        add(m,JdbcApi.CONNECTION,0,"java.lang.AutoCloseable");
        add(m,JdbcApi.STATEMENT,0,"java.lang.AutoCloseable");
        add(m,JdbcApi.PREPARED,0,JdbcApi.STATEMENT);
        add(m,JdbcApi.CALLABLE,0,JdbcApi.PREPARED);
        add(m,"java.util.Set",1,"java.util.Collection<$0>");
        add(m,"java.util.SortedSet",1,"java.util.Set<$0>");
        add(m,"java.util.NavigableSet",1,"java.util.SortedSet<$0>");
        add(m,"java.util.Queue",1,"java.util.Collection<$0>");
        add(m,"java.util.Deque",1,"java.util.Queue<$0>");
        add(m,"java.util.Map",2,object);
        add(m,"java.util.SortedMap",2,"java.util.Map<$0,$1>");
        add(m,"java.util.NavigableMap",2,"java.util.SortedMap<$0,$1>");
        add(m,"java.util.Map.Entry",2,object);
        add(m,"java.util.Iterator",1,object);
        add(m,"java.util.ListIterator",1,"java.util.Iterator<$0>");
        add(m,"java.util.RandomAccess",0,object);
        add(m,"java.util.AbstractCollection",1,object,"java.util.Collection<$0>");
        add(m,"java.util.AbstractList",1,"java.util.AbstractCollection<$0>","java.util.List<$0>");
        add(m,"java.util.AbstractSequentialList",1,"java.util.AbstractList<$0>");
        add(m,"java.util.AbstractSet",1,"java.util.AbstractCollection<$0>","java.util.Set<$0>");
        add(m,"java.util.AbstractQueue",1,"java.util.AbstractCollection<$0>","java.util.Queue<$0>");
        add(m,"java.util.AbstractMap",2,object,"java.util.Map<$0,$1>");
        add(m,"java.util.ArrayList",1,"java.util.AbstractList<$0>","java.util.List<$0>","java.util.RandomAccess",clone,serial);
        add(m,"java.util.LinkedList",1,"java.util.AbstractSequentialList<$0>","java.util.List<$0>","java.util.Deque<$0>",clone,serial);
        add(m,"java.util.HashSet",1,"java.util.AbstractSet<$0>","java.util.Set<$0>",clone,serial);
        add(m,"java.util.LinkedHashSet",1,"java.util.HashSet<$0>","java.util.Set<$0>",clone,serial);
        add(m,"java.util.TreeSet",1,"java.util.AbstractSet<$0>","java.util.NavigableSet<$0>",clone,serial);
        add(m,"java.util.ArrayDeque",1,"java.util.AbstractCollection<$0>","java.util.Deque<$0>",clone,serial);
        add(m,"java.util.PriorityQueue",1,"java.util.AbstractQueue<$0>",serial);
        add(m,"java.util.HashMap",2,"java.util.AbstractMap<$0,$1>","java.util.Map<$0,$1>",clone,serial);
        add(m,"java.util.LinkedHashMap",2,"java.util.HashMap<$0,$1>","java.util.Map<$0,$1>");
        add(m,"java.util.TreeMap",2,"java.util.AbstractMap<$0,$1>","java.util.NavigableMap<$0,$1>",clone,serial);
        add(m,"java.util.concurrent.ConcurrentMap",2,"java.util.Map<$0,$1>");
        add(m,"java.util.concurrent.ConcurrentHashMap",2,"java.util.AbstractMap<$0,$1>","java.util.concurrent.ConcurrentMap<$0,$1>",serial);
        add(m,"java.util.Optional",1,object);
        add(m,"java.lang.AutoCloseable",0,object);
        add(m,"java.io.Closeable",0,"java.lang.AutoCloseable");
        for(Map.Entry<String,String> exception:EXCEPTION_PARENTS.entrySet()){
            if(exception.getValue().isEmpty())add(m,exception.getKey(),0,object,serial);
            else add(m,exception.getKey(),0,exception.getValue());
        }
        return Collections.unmodifiableMap(m);
    }
    private static Map<String,String> exceptions(){
        Map<String,String> types=new LinkedHashMap<>();
        types.put("java.lang.Throwable","");types.put("java.lang.Exception","java.lang.Throwable");
        types.put("java.lang.Error","java.lang.Throwable");types.put("java.lang.AssertionError","java.lang.Error");
        types.put("java.lang.RuntimeException","java.lang.Exception");
        for(String name:Arrays.asList("IllegalArgumentException","IllegalStateException","NullPointerException","IndexOutOfBoundsException",
                "UnsupportedOperationException","ArithmeticException","NegativeArraySizeException","ArrayStoreException","ClassCastException","SecurityException"))
            types.put("java.lang."+name,"java.lang.RuntimeException");
        types.put("java.lang.NumberFormatException","java.lang.IllegalArgumentException");
        types.put("java.lang.ArrayIndexOutOfBoundsException","java.lang.IndexOutOfBoundsException");
        types.put("java.io.IOException","java.lang.Exception");types.put("java.io.FileNotFoundException","java.io.IOException");
        types.put("java.io.EOFException","java.io.IOException");types.put("java.sql.SQLException","java.lang.Exception");
        return Collections.unmodifiableMap(types);
    }
    static Map<String,String> exceptionParents(){return EXCEPTION_PARENTS;}
    static Set<String> names(){return TYPES.keySet();}
    static boolean contains(String name){return TYPES.containsKey(name);}
    static boolean validUse(String name,String use){
        Declaration d=TYPES.get(name);if(d==null)return false;
        List<String> args=DeclaredTypeResolver.typeArguments(use);
        return use.indexOf('<')<0||args!=null&&d.arity==args.size();
    }
    static List<String> parents(String name,String use){
        Declaration d=TYPES.get(name);if(d==null||!validUse(name,use))return Collections.emptyList();
        List<String> args=DeclaredTypeResolver.typeArguments(use),out=new ArrayList<>();
        for(String template:d.parents){
            if(args==null&&d.arity>0){out.add(TypeEnvironment.raw(template));continue;}
            String value=template;
            if(args!=null){ // one-pass substitution: never reinterpret tokens inside an argument
                java.util.regex.Matcher matcher=java.util.regex.Pattern.compile("\\$([0-9]+)").matcher(template);
                StringBuffer result=new StringBuffer();
                while(matcher.find())matcher.appendReplacement(result,java.util.regex.Matcher.quoteReplacement(args.get(Integer.parseInt(matcher.group(1)))));
                matcher.appendTail(result);value=result.toString();
            }
            out.add(value);
        }
        return out;
    }
    static boolean rawAssignable(String target,String source){
        Set<String> seen=new HashSet<>();Deque<String> pending=new ArrayDeque<>();pending.add(source);
        while(!pending.isEmpty()){
            String next=pending.removeFirst();if(!seen.add(next))continue;
            if(target.equals(next))return true;
            for(String parent:parents(next,next))pending.add(TypeEnvironment.raw(parent));
        }
        return false;
    }
}
