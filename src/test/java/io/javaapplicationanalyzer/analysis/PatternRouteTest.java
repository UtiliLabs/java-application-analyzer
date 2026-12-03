package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Typed pattern scope and route safety: independently enumerated positive and negative cases. */
public final class PatternRouteTest {
    private static int checks;
    private static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
    private static Set<String> log(Row row){Set<String> result=new TreeSet<>();row.flowFacts.forEach(f->{if(f.destination.equals("로그 인자"))result.add(f.source);});return result;}
    private static String method(String name,String body){return "@GetMapping(\"/"+name+"\") void "+name+"(@RequestParam String phoneNo, @RequestParam boolean flag){"+body+"}";}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-pattern-route");
        try{
            String source="package fixture; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; @RestController class Api { Logger log; String s; "
                +method("and","Object x=phoneNo;if(x instanceof String p && !p.isEmpty())log.info(p);")
                +method("guard","Object x=phoneNo;if(!(x instanceof String p))return;log.info(p);")
                +method("or","Object x=phoneNo;if(!(x instanceof String p)||p.isEmpty())return;log.info(p);")
                +method("zero","Object x=phoneNo;if(x instanceof String p && false)log.info(p);")
                +method("safe","Object x=\"safe\";if(x instanceof String p)log.info(p);")
                +method("nullPattern","if(null instanceof String p)log.info(phoneNo);")
                +method("scope","Object x=phoneNo;if(x instanceof String s){log.info(s);}log.info(s);")
                +method("scopeSafe","Object x=phoneNo;if(x instanceof String s){}log.info(s);")
                +method("nested","{Object x=phoneNo;if(!(x instanceof String s))return;log.info(s);}log.info(s);")
                +method("mismatch","Object x=phoneNo;if(x instanceof Integer p)log.info(phoneNo);")
                +method("ternary","Object x=phoneNo;String q=x instanceof String p?p:\"fixed\";log.info(q);")
                +method("reassign","Object x=phoneNo;if(x instanceof String p){p=\"fixed\";log.info(p);}")
                +method("guardNullImpossible","Object x=phoneNo;switch(x){case String p when null==p -> log.info(phoneNo);default -> {}}")
                +method("guardNotNull","Object x=phoneNo;switch(x){case String p when !(p==null) -> log.info(p);default -> {}}")
                +method("guardReassigned","Object x=phoneNo;if(x instanceof String p){p=null;if(p!=null)log.info(phoneNo);}")
                +method("guardCompound","Object x=phoneNo;switch(x){case String p when p!=null && !(null==p) -> log.info(p);default -> {}}")
                +method("cleanDefault","Object x=\"FIXTURE\";switch(x){case Integer p -> {} case null, default -> log.info(phoneNo);}")
                +method("cleanMatch","Object x=\"FIXTURE\";switch(x){case String p -> {} case null, default -> log.info(phoneNo);}")
                +method("cleanAlias","Object x=\"FIXTURE\";Object y=x;switch(y){case Integer p -> {} case null, default -> log.info(phoneNo);}")
                +method("cleanReassign","Object x=\"FIXTURE\";x=null;switch(x){case String p -> {} case null, default -> log.info(phoneNo);}")
                +method("combinedNull","Object x=null;switch(x){case String p -> {} case null, default -> log.info(phoneNo);}")
                +method("combinedMiss","Object x=phoneNo;switch(x){case Integer p -> {} case null, default -> log.info(phoneNo);}")
                +method("combinedMatch","Object x=phoneNo;if(x==null)return;switch(x){case String p -> {} case null, default -> log.info(phoneNo);}")
                +method("guardKnownNull","Object x=null;switch(x){case null -> log.info(phoneNo);case String p -> {} default -> {}}")
                +method("record", "Object x=new Data(phoneNo);if(x instanceof Data(String p))log.info(p);")
                +method("recordVar", "Object x=new Data(phoneNo);if(x instanceof Data(var p))log.info(p);")
                +method("recordNested", "Object x=new Outer(new Data(phoneNo));if(x instanceof Outer(Data(var p)))log.info(p);")
                +method("recordSafe", "Object x=new Data(\"fixed\");if(x instanceof Data(var p))log.info(p);")
                +method("recordElse", "Object x=new Data(phoneNo);if(x instanceof Data(var p)){}else log.info(phoneNo);")
                +method("recordGuard", "Object x=new Data(phoneNo);if(!(x instanceof Data(var p)))return;log.info(p);")
                +method("recordNull", "if(null instanceof Data(var p))log.info(phoneNo);")
                +method("recordNullField", "Object x=new Data(null);if(x instanceof Data(String p)){}else log.info(phoneNo);")
                +method("nullRecordAlias", "Object x=null;if(x instanceof Data(var p)){}else log.info(phoneNo);")
                +method("nullGuard", "Object x=new Data(null);try{if(x instanceof Data(var p)&&p.isEmpty())return;}catch(NullPointerException ex){log.info(phoneNo);}")
                +method("recordScope", "Object x=new Data(phoneNo);if(x instanceof Data(var s)){}log.info(s);")
                +method("falseScope", "Object x=phoneNo;if(x instanceof String s && false){}else log.info(s);")
                +method("recordAccessor", "Object x=new Custom(phoneNo);if(x instanceof Custom(var p))log.info(p);")
                +method("unresolved","Object x=phoneNo;if(x instanceof String p && test(p))log.info(p);")
                +method("unresolvedExternal","Object x=phoneNo;if(x instanceof String p && external.test(p))log.info(p);")
                +"External external; interface External{boolean test(String p);} boolean test(String p){return true;} @GetMapping(\"/retrieveCustomerTransactionHistoryDetails\") void route(){} @GetMapping(\"/1234567890123456\") void hidden(){} @GetMapping(\"/abcdefghijklmnopqrstuvwxyz0123456789\") void opaque(){} } record Data(String value){} record Outer(Data data){} record Custom(String value){public String value(){return value.trim();}}";
            Files.write(root.resolve("Api.java"),source.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            for(String name:Arrays.asList("and","guard","or","scope","nested","ternary","record","recordVar","recordNested","recordGuard","guardNotNull","guardCompound","guardKnownNull","combinedNull","combinedMiss","cleanDefault","cleanAlias","cleanReassign","unresolved"))check(rows.containsKey("/"+name)&&log(rows.get("/"+name)).equals(Collections.singleton("phoneNo")),name);
            for(String name:Arrays.asList("zero","safe","nullPattern","scopeSafe","mismatch","reassign","unresolvedExternal","recordSafe","recordElse","recordNull","recordNullField","recordScope","falseScope","recordAccessor","guardNullImpossible","guardReassigned","combinedMatch","cleanMatch"))check(rows.containsKey("/"+name)&&log(rows.get("/"+name)).isEmpty(),name);
            check(rows.get("/unresolvedExternal").get("DIAGNOSTICS").contains("부작용 가능 조건식"),"unknown call must remain unresolved");
            check(log(rows.get("/nullRecordAlias")).equals(Collections.singleton("phoneNo")),"known null record selector reaches the false branch");
            check(log(rows.get("/nullGuard")).equals(Collections.singleton("phoneNo")),"null pattern guard reaches the catch handler");
            check(rows.containsKey("/retrieveCustomerTransactionHistoryDetails"),"long word route");
            check(!rows.containsKey("/1234567890123456")&&!rows.containsKey("/abcdefghijklmnopqrstuvwxyz0123456789"),"secret-like routes suppressed");
            for(String value:Arrays.asList("/retrieve-customer-transaction-history-details","/retrieveCustomerTransactionHistoryDetails","/customer/{id}","/한글/거래"))check(RouteSafety.safe(value,512),value);
            for(String value:Arrays.asList("/token=abc","/1234567890123456","/abcdefghijklmnopqrstuvwxyz0123456789","/ThisIsMyVerySecretAccessTokenValue","/abc?token=x","/abc#secret","/x/${token}","/x/abc\nfoo","/a@example.invalid","/aaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbb","/abc%31%32%33","/token=foo","/AKIAABCDEFGHIJKLMNOP"))check(!RouteSafety.safe(value,512),"protected route");
            System.out.println("Pattern and route checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){for(Path p:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
