package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

/** Cross-region abrupt transfers must reach their lexical destination, including finally. */
public final class LabeledFlowTest {
    private static int checks;
    private static void check(boolean value,String message){if(!value)throw new AssertionError(message);checks++;}
    public static void main(String[] args)throws Exception{
        ClassTree sample=(ClassTree)ParserAdapter.parse("class Sample{void f(){outer:for(int i=0;i<1;i++){switch(i){case 0:continue outer;default:break;}} outer:{break outer;}}}").getTypeDecls().get(0);
        MethodTree method=(MethodTree)sample.getMembers().get(0);
        MethodControlPlan control=new MethodShape(method).control;
        List<StatementTree> body=method.getBody().getStatements();
        LabeledStatementTree first=(LabeledStatementTree)body.get(0),second=(LabeledStatementTree)body.get(1);
        ForLoopTree loop=(ForLoopTree)first.getStatement();
        SwitchTree sw=(SwitchTree)((BlockTree)loop.getStatement()).getStatements().get(0);
        StatementTree next=sw.getCases().get(0).getStatements().get(0),stop=sw.getCases().get(1).getStatements().get(0),stopLabel=((BlockTree)second.getStatement()).getStatements().get(0);
        check(control.jumpTarget(next)==loop,"continue binds enclosing loop identity");
        check(control.jumpTarget(stop)==sw,"unlabelled break binds switch identity");
        check(control.jumpTarget(stopLabel)==second&&control.jumpTarget(stopLabel)!=first,"sequential same-name labels remain distinct");
        FlowCompletion<Object> jump=FlowCompletion.jump(FlowCompletion.Kind.BREAK,second);
        check(jump.reaches(FlowCompletion.Kind.BREAK,second)&&!jump.reaches(FlowCompletion.Kind.BREAK,first),"jump only reaches bound identity");
        check(!jump.reaches(FlowCompletion.Kind.CONTINUE,second),"break is not continue");
        check(control.sequence(body)==control.sequence(new ArrayList<>(body)),"structurally equal immutable sequence reuses compiled graph");
        Map<String,String> cases=new LinkedHashMap<>();
        cases.put("block","String value=null; outer:{value=phoneNo;break outer;} log.info(value);");
        cases.put("nested","String value=null; outer:for(int i=0;i<2;i++){for(int j=0;j<1;j++){value=phoneNo;break outer;} value=null;} log.info(value);");
        cases.put("switchBreak","String value=null; outer:{switch(1){case 1:value=phoneNo;break outer;default:break;}value=null;} log.info(value);");
        cases.put("next","String value=null; outer:for(int i=0;i<2;i++){for(int j=0;j<1;j++){value=phoneNo;continue outer;}value=null;} log.info(value);");
        cases.put("switchNext","String value=null; outer:for(int i=0;i<2;i++){switch(1){case 1:value=phoneNo;continue outer;default:break;}value=null;} log.info(value);");
        cases.put("finallyClear","String value=phoneNo; outer:{try{break outer;}finally{value=null;}}log.info(value);");
        cases.put("finallyWrite","String value=null; outer:{try{break outer;}finally{value=phoneNo;}}log.info(value);");
        cases.put("override","String value=null; outer:for(int i=0;i<2;i++){try{break outer;}finally{value=phoneNo;continue outer;}}log.info(value);");
        cases.put("localBreak","String value=phoneNo; outer:{while(true){break;}value=null;}log.info(value);");
        cases.put("doNext","String value=null; outer:do{value=phoneNo;continue outer;}while(false);log.info(value);");
        cases.put("whileBreak","String value=null; outer:while(true){while(true){value=phoneNo;break outer;}}log.info(value);");
        cases.put("after","String value=phoneNo; outer:{break outer;}value=null;log.info(value);");
        Set<String> expected=new HashSet<>(Arrays.asList("block","nested","switchBreak","next","switchNext","finallyWrite","override","doNext","whileBreak"));
        Path root=Files.createTempDirectory("jaa-label");
        try{
            StringBuilder source=new StringBuilder("import org.springframework.web.bind.annotation.*;import org.slf4j.Logger;@RestController class Api{Logger log;");
            for(Map.Entry<String,String> item:cases.entrySet())source.append("@GetMapping(\"/").append(item.getKey()).append("\") void ").append(item.getKey()).append("(@RequestParam String phoneNo){").append(item.getValue()).append("}");
            source.append("}");Path file=root.resolve("Api.java");byte[] original=source.toString().getBytes(StandardCharsets.UTF_8);Files.write(file,original);
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();for(JavaSourceAnalyzer.Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==cases.size(),"all routes");
            for(String name:cases.keySet()){
                JavaSourceAnalyzer.Row row=rows.get("/"+name);
                boolean actual=row.flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자"));
                check(actual==expected.contains(name),name+" expected="+expected.contains(name)+" actual="+actual+" diagnostics="+row.get("DIAGNOSTICS"));
            }
            check(Arrays.equals(Files.readAllBytes(file),original),"source unchanged");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){for(Path path:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);}}
        System.out.println("Labeled flow checks: "+checks+" passed");
    }
}
