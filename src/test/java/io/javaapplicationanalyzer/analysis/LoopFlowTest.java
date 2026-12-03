package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 독립 기대값: 동적 반복, 요소 전달, 객체 별칭의 실제 원천과 목적지를 검증한다. */
public final class LoopFlowTest {
    private static int checks;
    private static void check(boolean result,String message){if(!result)throw new AssertionError(message);checks++;}
    private static boolean sink(Row row,String source){return row.flowFacts.stream().anyMatch(f->f.source.equals(source)&&f.destination.equals("로그 인자"));}
    private static boolean noLog(Row row){return row.flowFacts.stream().noneMatch(f->f.destination.equals("로그 인자"));}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-loop-정답 ");
        try{
            String input="package fixture; import java.util.List; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; import java.util.Base64; "
                +"@RestController class Api { Logger log; Unknown unknown; "
                +"@GetMapping(\"/inside\") void inside(@RequestParam String phoneNo,@RequestParam int n){for(int i=0;i<n;i++)log.info(phoneNo); } "
                +"@GetMapping(\"/condition\") void condition(@RequestParam String phoneNo,@RequestParam int n){for(int i=0;i<n;i++){if(i==2)log.info(phoneNo);}} "
                +"@GetMapping(\"/after\") void after(@RequestParam String phoneNo,@RequestParam int n){for(int i=0;i<n;i++){}log.info(phoneNo); } "
                +"@GetMapping(\"/zero\") void zero(@RequestParam String phoneNo){for(int i=0;i<0;i++){if(i==0)log.info(phoneNo);}} "
                +"@GetMapping(\"/negative\") void negative(@RequestParam String phoneNo,@RequestParam int n){for(int i=0;i<n;i++){if(i<0)log.info(phoneNo);}} "
                +"@GetMapping(\"/exact\") void exact(@RequestParam String phoneNo){for(int i=0;i<3;i++){if(i==1)log.info(phoneNo);}} "
                +"@GetMapping(\"/zero-or-clear\") void clear(@RequestParam String phoneNo,@RequestParam int n){for(int i=0;i<n;i++){phoneNo=\"fixed\";}log.info(phoneNo);} "
                +"@GetMapping(\"/break\") void stop(@RequestParam String phoneNo,@RequestParam int n){for(int i=0;i<n;i++){break;}log.info(phoneNo);} "
                +"@GetMapping(\"/continue\") void skip(@RequestParam String phoneNo,@RequestParam int n){for(int i=0;i<n;i++){if(i>=0)continue;log.info(phoneNo);}} "
                +"@GetMapping(\"/do\") void doLoop(@RequestParam String phoneNo,@RequestParam int n){int i=0;do{phoneNo=\"fixed\";i++;}while(i<n);log.info(phoneNo);} "
                +"@GetMapping(\"/while\") void whileLoop(@RequestParam String phoneNo,@RequestParam int n){int i=0;while(i<n){log.info(phoneNo);i++;}log.info(phoneNo);} "
                +"@GetMapping(\"/list\") void list(@RequestParam List<String> phoneNo){for(String item:phoneNo)log.info(item);} "
                +"@GetMapping(\"/array\") void array(@RequestParam String[] email){for(String item:email)log.info(item);} "
                +"@PostMapping(\"/dto\") void dto(@RequestBody List<Contact> body){for(Contact item:body)log.info(item.getPhone());} "
                +"@PostMapping(\"/field\") void field(@RequestBody Envelope body){for(Contact item:body.getItems())log.info(item.getPhone());} "
                +"@PostMapping(\"/service\") void service(@RequestBody List<Contact> body){read(body);} void read(List<Contact> items){for(Contact item:items)log.info(item.getPhone());} "
                +"@GetMapping(\"/raw\") void raw(@RequestParam List phoneNo){for(Object item:phoneNo)log.info(item);} "
                +"@GetMapping(\"/fake\") void fake(@RequestParam FakeList<String> phoneNo){for(String item:phoneNo)log.info(item);} "
                +"@GetMapping(\"/alias\") void alias(@RequestParam String phoneNo){Bean bean=new Bean();Bean alias=bean;alias.setPhone(phoneNo);log.info(bean.getPhone());} "
                +"@GetMapping(\"/paren\") void paren(@RequestParam String phoneNo){Bean bean=new Bean();Bean alias=(bean);(alias).setPhone(phoneNo);log.info(bean.getPhone());} "
                +"@GetMapping(\"/alias-clear\") void aliasClear(@RequestParam String phoneNo){Bean bean=new Bean();Bean alias=bean;alias.setPhone(phoneNo);bean.setPhone(\"fixed\");log.info(alias.getPhone());} "
                +"@GetMapping(\"/alias-separate\") void aliasSeparate(@RequestParam String phoneNo){Bean first=new Bean();Bean alias=first;Bean second=new Bean();alias.setPhone(phoneNo);second.setPhone(\"fixed\");log.info(first.getPhone());} "
                +"@GetMapping(\"/shadow\") void shadow(@RequestParam String phoneNo){Shadow bean=new Shadow();Shadow alias=bean;alias.setPhone(phoneNo);log.info(bean.getPhone());} "
                +"@GetMapping(\"/loop-alias\") void loopAlias(@RequestParam String phoneNo,@RequestParam int n){Bean bean=new Bean();Bean alias=bean;for(int i=0;i<n;i++){alias.setPhone(phoneNo);}log.info(bean.getPhone());} "
                +"@GetMapping(\"/encoding\") void encoding(@RequestParam String phoneNo,@RequestParam int n){String value=phoneNo;for(int i=0;i<n;i++)value=Base64.getEncoder().encodeToString(phoneNo.getBytes());log.info(value);} "
                +"@GetMapping(\"/var-counter\") void varCounter(@RequestParam String phoneNo){for(var i=0;i<3;i++){if(i==1)log.info(phoneNo);}} "
                +"@GetMapping(\"/var-zero\") void varZero(@RequestParam String phoneNo){for(var i=0;i<0;i++)log.info(phoneNo);} "
                +"@GetMapping(\"/var-alias\") void varAlias(@RequestParam String phoneNo){var bean=(new Bean());var alias=((bean));alias.setPhone(phoneNo);log.info(bean.getPhone());} "
                +"@GetMapping(\"/var-clear\") void varClear(@RequestParam String phoneNo){var bean=(new Bean());var alias=((bean));alias.setPhone(phoneNo);bean.setPhone(\"fixed\");log.info(alias.getPhone());} "
                +"@GetMapping(\"/while-zero\") void wz(@RequestParam String phoneNo){int i=1;while(i<1){log.info(phoneNo);i++;}} "
                +"@GetMapping(\"/stride-no\") void sn(@RequestParam String phoneNo){for(int i=1;i<7;i+=2){if(i==2)log.info(phoneNo);}} "
                +"@GetMapping(\"/stride-yes\") void sy(@RequestParam String phoneNo){for(int i=1;i<7;i+=2){if(i==5)log.info(phoneNo);}} "
                +"@GetMapping(\"/desc-no\") void dn(@RequestParam String phoneNo){for(int i=7;i>1;i--){if(i==1)log.info(phoneNo);}} "
                +"@GetMapping(\"/desc-yes\") void dy(@RequestParam String phoneNo){for(int i=7;i>1;i-=2){if(i==3)log.info(phoneNo);}} "
                +"@GetMapping(\"/nested-alias\") void na(@RequestParam String phoneNo){Holder h=new Holder();Bean b=new Bean();h.setBean(b);b.setPhone(phoneNo);log.info(h.getBean().getPhone());} "
                +"@GetMapping(\"/nested-clear\") void nc(@RequestParam String phoneNo){Holder h=new Holder();Bean b=new Bean();h.setBean(b);b.setPhone(phoneNo);h.getBean().setPhone(\"fixed\");log.info(b.getPhone());} "
                +"@GetMapping(\"/nested-reassign\") void nr(@RequestParam String phoneNo){Holder h=new Holder();Bean b=new Bean();h.setBean(b);b=new Bean();b.setPhone(phoneNo);log.info(h.getBean().getPhone());} "
                +"@GetMapping(\"/nested-ctor\") void nct(@RequestParam String phoneNo){Bean b=new Bean();Holder h=new Holder(b);b.setPhone(phoneNo);log.info(h.getBean().getPhone());} "
                +"@GetMapping(\"/escaped\") void escaped(@RequestParam String phoneNo){Bean bean=new Bean();Bean alias=bean;alias.setPhone(phoneNo);unknown.change(bean);log.info(alias.getPhone());} "
                +"} class Contact {public String phoneNo; String getPhone(){return phoneNo;}} class Envelope {public List<Contact> items; List<Contact> getItems(){return items;}} "
                +"class Bean {String phone; void setPhone(String value){phone=value;} String getPhone(){return phone;}} "
                +"class Holder {Bean bean; Holder(){} Holder(Bean value){bean=value;} void setBean(Bean value){bean=value;} Bean getBean(){return bean;}} "
                +"class Shadow {String phone; void setPhone(String phone){phone=phone;} String getPhone(){return phone;}} "
                +"interface Unknown {void change(Bean bean);} interface FakeList<T> extends Iterable<T> {}";
            Path source=root.resolve("Api.java");Files.write(source,input.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==39,"all 39 API declarations");
            for(String route:Arrays.asList("/inside","/condition","/after","/exact","/zero-or-clear","/break","/while","/alias","/paren","/alias-separate","/loop-alias","/encoding","/var-counter","/var-alias","/stride-yes","/desc-yes","/nested-alias","/nested-ctor")){
                check(sink(rows.get(route),"phoneNo"),route+" actual request source -> log");check(rows.get(route).get("LOG_PRIV").equals("Y")&&rows.get(route).get("ISSUES").contains("PRIVACY_LOG"),route+" classification and rule");
            }
            for(String route:Arrays.asList("/zero","/negative","/continue","/do","/raw","/fake","/alias-clear","/shadow","/escaped","/var-zero","/var-clear","/while-zero","/stride-no","/desc-no","/nested-reassign"))check(noLog(rows.get(route)),route+" impossible, cleared or unresolved origin excluded");
            check(noLog(rows.get("/nested-clear")),"nested overwrite does not retain old source");
            check(rows.get("/var-counter").items("OTHER_SINKS").size()==1&&rows.get("/var-counter").get("OTHER_SINKS").contains("#2"),"inferred int counter exact branch");
            check(rows.get("/exact").items("OTHER_SINKS").size()==1&&rows.get("/exact").get("OTHER_SINKS").contains("#2"),"known counter exact branch");
            check(rows.get("/zero-or-clear").items("OTHER_SINKS").size()==1,"only zero iterations retain input");
            check(sink(rows.get("/list"),"phoneNo[]")&&rows.get("/list").get("LOG_PRIV").equals("Y"),"typed list element");
            check(sink(rows.get("/array"),"email[]")&&rows.get("/array").get("LOG_PRIV").equals("Y"),"typed array element");
            for(String route:Arrays.asList("/dto","/field","/service")){
                String path=route.equals("/field")?"body.items[].phoneNo":"body[].phoneNo";
                check(sink(rows.get(route),path)&&rows.get(route).get("LOG_PRIV").equals("Y"),route+" DTO element retains actual field source");
            }
            check(rows.get("/raw").get("DIAGNOSTICS").contains("컬렉션 요소"),"raw list unresolved diagnostic");
            check(rows.get("/encoding").flowFacts.stream().anyMatch(f->f.destination.equals("로그 인자")&&f.protection.equals("ORIGINAL"))&&rows.get("/encoding").flowFacts.stream().anyMatch(f->f.destination.equals("로그 인자")&&f.protection.equals("ENCODED")),"loop merge keeps different protection states");
            check(rows.get("/inside").get("DIAGNOSTICS").contains("동적 반복"),"approximation explicitly diagnosed");
            check(Arrays.equals(Files.readAllBytes(source),input.getBytes(StandardCharsets.UTF_8)),"input unchanged");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){for(Path p:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Loop and alias flow checks: "+checks+" passed");
    }
}
