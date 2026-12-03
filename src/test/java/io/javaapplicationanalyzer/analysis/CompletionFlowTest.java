package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

/** Abrupt transfers suspend and resume one outcome; allocation identity survives finally. */
public final class CompletionFlowTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    public static void main(String[] args)throws Exception{
        FlowCompletion<Object> pending=FlowCompletion.thrown(Collections.singleton("type"));
        check(FlowCompletion.resume(pending,FlowCompletion.normal())==pending,"normal cleanup resumes throw");
        check(FlowCompletion.resume(pending,FlowCompletion.aborted())==FlowCompletion.aborted(),"unresolved cleanup never restores a proven transfer");
        ClassTree sample=(ClassTree)ParserAdapter.parse("class Sample{void f(){outer:{break outer;}}}").getTypeDecls().get(0);
        MethodTree method=(MethodTree)sample.getMembers().get(0);
        StatementTree region=method.getBody().getStatements().get(0);
        FlowCompletion<Object> brk=FlowCompletion.jump(FlowCompletion.Kind.BREAK,region);
        check(FlowCompletion.resume(pending,brk)==brk,"abrupt cleanup supersedes throw");
        FlowPath<DataOrigin> normal=OriginValueAdapter.path(Collections.emptyMap(),Collections.emptyMap(),"");
        check(MethodExecutionEngine.exits(Collections.singletonList(normal),false).pathsComplete,"normal void exit witnessed");
        check(!MethodExecutionEngine.exits(Collections.singletonList(normal),true).pathsComplete,"missing value return is incomplete");
        check(!MethodExecutionEngine.exits(Collections.emptyList(),false).pathsComplete,"empty traversal is not an observed exit");
        normal.completion=FlowCompletion.thrown(null);
        MethodExecutionEngine.ExitEvidence unknown=MethodExecutionEngine.exits(Collections.singletonList(normal),true);
        check(unknown.pathsComplete&&!unknown.effectsResolved,"unknown exception type preserves the modeled abrupt exit");
        normal.abort();
        check(!MethodExecutionEngine.exits(Collections.singletonList(normal),false).pathsComplete,"aborted path is an incomplete exit");
        Path root=Files.createTempDirectory("jaa-completion");
        try{
            String src="import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;@RestController class Api{Logger log;Unknown unknown;"
                +""
                +"Box add(String v){Box b=new Box();try{return b;}finally{b.set(v);}}"
                +"Box clear(String v){Box b=new Box();b.set(v);try{return b;}finally{b.set(null);}}"
                +"Box reassign(String v){Box b=new Box();Box alias=b;try{return b;}finally{b=new Box();alias.set(v);}}"
                +"Box override(String v){Box b=new Box();b.set(v);try{return b;}finally{return new Box();}}"
                +"Box nested(String v){Box b=new Box();try{try{return b;}finally{b.set(v);}}finally{b.set(null);}}"
                +"Box escaped(String v){Box b=new Box();b.set(v);try{return b;}finally{unknown.change(b);}}"
                +"@GetMapping(\"/add\") void a(@RequestParam String phoneNo){log.info(add(phoneNo).getValue());}"
                +"@GetMapping(\"/clear\") void c(@RequestParam String phoneNo){log.info(clear(phoneNo).getValue());}"
                +"@GetMapping(\"/reassign\") void r(@RequestParam String phoneNo){log.info(reassign(phoneNo).getValue());}"
                +"@GetMapping(\"/override\") void o(@RequestParam String phoneNo){log.info(override(phoneNo).getValue());}"
                +"@GetMapping(\"/nested\") void n(@RequestParam String phoneNo){log.info(nested(phoneNo).getValue());}"
                +"@GetMapping(\"/escaped\") void e(@RequestParam String phoneNo){log.info(escaped(phoneNo).getValue());}"
                +"@GetMapping(\"/return\") Box ret(@RequestParam String phoneNo){Box b=new Box();try{return b;}finally{b.set(phoneNo);}}"
                +"@GetMapping(\"/returnClear\") Box retClear(@RequestParam String phoneNo){Box b=new Box();b.set(phoneNo);try{return b;}finally{b.set(null);}}"
                +"}class Box{public String value;void set(String v){value=v;}public String getValue(){return value;}}interface Unknown{void change(Box b);}";
            Path file=root.resolve("Api.java");Files.write(file,src.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();for(JavaSourceAnalyzer.Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==8,"all fixture routes");
            for(String path:Arrays.asList("/add","/reassign","/clear","/override","/nested","/escaped")){
                boolean actual=rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자"));
                check(actual==Arrays.asList("/add","/reassign").contains(path),path+" actual="+actual);
            }
            check(rows.get("/return").get("RES_PI").equals("Y"),"final heap used for API return");
            check(!rows.get("/returnClear").get("RES_PI").equals("Y"),"cleared heap not published from stale return");
            check(Arrays.equals(Files.readAllBytes(file),src.getBytes(StandardCharsets.UTF_8)),"source unchanged");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){for(Path path:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);}}
        System.out.println("Completion flow checks: "+checks+" passed");
    }
}
