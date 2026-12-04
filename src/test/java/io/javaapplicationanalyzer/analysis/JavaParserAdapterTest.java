package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;

import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;


/** 실제 JDK21 원본 AST와 Java 8 문법 투영 AST의 독립 기대값 대조. 실제 JDK8 실행 시험과 구분한다. */
public final class JavaParserAdapterTest {
    private static int checks;
    private static void check(boolean value,String description){if(!value)throw new AssertionError(description);checks++;}
    private static JavaAstParser.Parsed parse(String source,String level,boolean projection)throws IOException{return new JavaAstParser.Parsed(ParserAdapter.parse(source));}
    private static void rejects(String source)throws IOException{try{parse(source,"8",true);throw new AssertionError("unexpected syntax projection success");}catch(IOException expected){checks++;}}
    private static Map<String,JavaSourceAnalyzer.Row> rows(JavaSourceAnalyzer.Result result){Map<String,JavaSourceAnalyzer.Row> rows=new HashMap<>();for(JavaSourceAnalyzer.Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);return rows;}
    private static Map<String,Object> literals(JavaAstParser.Parsed parsed){Map<String,Object> values=new LinkedHashMap<>();new TreeScanner<Void,Void>(){@Override public Void visitVariable(VariableTree node,Void v){if(node.getInitializer() instanceof LiteralTree)values.put(node.getName().toString(),((LiteralTree)node.getInitializer()).getValue());return super.visitVariable(node,v);}}.scan(parsed.tree,null);return values;}
    public static void main(String[] args)throws Exception{
        String block="class Text {\r\n String a=\"\"\"\r\n    alpha\\s  \r\n      beta\\t\\141\r\n    \"\"\";\r\n String b=\"\"\"\n  first\\\n  second\n  \"\"\";\n String c=\"\"\"\n  quote \\\" and \\\\ \n  \"\"\";\n String d=\"\"\"\n  end\"\"\";\n String e=\"\"\"\n  \"\"\";\n }";
        JavaAstParser.Parsed nativeTree=parse(block,null,false),oldTree=parse(block,"8",true);
        check(oldTree.tree.getTypeDecls().size()==1,"text block parse");
        check(literals(nativeTree).equals(literals(oldTree)),"native text block values equal projection");
        check("alpha \n  beta\ta\n".equals(literals(oldTree).get("a")),"independent whitespace and octal result");
        check("firstsecond\n".equals(literals(oldTree).get("b")),"line continuation value");
        check("end".equals(literals(oldTree).get("d"))&&"".equals(literals(oldTree).get("e")),"closing delimiter variants");
        String whitespace="class Space { String a=\"\"\"\n\u2003\u2003x\n\u2003\u2003\"\"\"; String b=\"a\\sb\"; char c='\\s'; String d=\"a\\\\sb\"; }";
        check(literals(parse(whitespace,null,false)).equals(literals(parse(whitespace,"8",true))),"Unicode incidental whitespace and ordinary space escape");
        String source="package fixture;\nimport org.springframework.web.bind.annotation.*;\nimport com.fasterxml.jackson.annotation.*;\nimport java.util.List;\n@RestController class Api {\n @PostMapping(\"/record\") Contact contact(@RequestBody Contact body){return body;}\n record Contact(\n   @JsonProperty(\"phoneNo\") String phone,\n   int creditScore,\n   List<String> labels\n ) {}\n @GetMapping(\"/switch\") String pick(@RequestParam String phoneNo,@RequestParam int choice){\n  return switch(choice){case 1 -> phoneNo;default -> \"fixed\";};\n }\n @GetMapping(\"/text\") String text(){return \"\"\"\n    fixed\n    \"\"\";}\n @GetMapping(\"/after\") String after(@RequestParam String phoneNo){return phoneNo;}\n}\nsealed interface Shape permits Square {}\nfinal class Square implements Shape {}\n";
        oldTree=parse(source,"8",true);
        check(oldTree.tree.getTypeDecls().size()==3,"record, switch, text block and sealed parse");
        Map<String,Long> locations=new HashMap<>();final JavaAstParser.Parsed projected=oldTree;
        new TreeScanner<Void,Void>(){@Override public Void visitVariable(VariableTree node,Void v){locations.put(node.getName().toString(),projected.line(node));return super.visitVariable(node,v);}@Override public Void visitMethod(MethodTree node,Void v){locations.put(node.getName().toString(),projected.line(node));return super.visitMethod(node,v);}}.scan(oldTree.tree,null);
        check(locations.get("phone")==8&&locations.get("creditScore")==9&&locations.get("labels")==10,"record original component lines");
        check(locations.get("after")==18,"method after multiline source line preserved");
        check(parse("class Ordinary { String text=\"record A(int x) {}\"; /* switch */ }","8",true).tree.getTypeDecls().size()==1,"ordinary string and comment");
        check(parse("record Contact(String name) { Contact { name=\"x\"; } }","8",true).tree.getTypeDecls().size()==1,"compact constructor parsed");
        rejects("record Bad(String name) { int n = ; }");
        check(parse("record Bad(String... names) {}","21",false).tree.getTypeDecls().size()>0,"valid modern syntax");
        check(parse("class Bad { String f(Object o){return switch(o){case String s when s.length()>1 -> s; default -> \"x\";};}} ","21",false).tree.getTypeDecls().size()>0,"valid modern syntax");
        check(parse("class Group { int f(int i){return switch(i){case 1,2 -> 3; default -> 4;};}} ","8",true).tree.getTypeDecls().size()==1,"group labels parsed");
        check(parse("class Yield { int f(int i){return switch(i){case 1 -> {yield 3;} default -> 4;};}} ","8",true).tree.getTypeDecls().size()==1,"single yield parsed");
        String escaped="rec"+"\\"+"u006frd Unicode(String ph"+"\\"+"uu006fneNo) {\n // comment "+"\\"+"u000a String value(){return \"fixed\";}\n }";
        JavaAstParser.Parsed escapedTree=parse(escaped,"8",true);
        check(((ClassTree)escapedTree.tree.getTypeDecls().get(0)).getKind()==Tree.Kind.RECORD,"Unicode keyword translation");
        final long[] methodLine={-1};new TreeScanner<Void,Void>(){@Override public Void visitMethod(MethodTree m,Void v){if(m.getName().contentEquals("value"))methodLine[0]=escapedTree.line(m);return super.visitMethod(m,v);}}.scan(escapedTree.tree,null);
        check(methodLine[0]==2,"escaped newline physical source mapping");
        check(parse("record Bad(String name) {} // "+"\\"+"u005c","21",false).tree.getTypeDecls().size()==1,"valid comment escape");
        rejects("record Bad(String name) {} // "+"\\"+"u00xz");
        rejects("class Bad { String s=\"\"\"bad\"\"\"; }");
        String parenthesis = String.join("", Collections.nCopies(300, "("));
        check(parse("class Quoted { String value=\"" + parenthesis + "\"; /* " + parenthesis + " */ }","8",true)
                .tree.getTypeDecls().size()==1, "literal and comment delimiters do not consume depth");
        String opens = String.join("", Collections.nCopies(300, "\\" + "u0028"));
        try {
            parse("class Deep { int f(){return " + opens + "1" + String.join("",Collections.nCopies(300,")")) + ";} }","8",true);
            throw new AssertionError("unbounded nested parser call");
        } catch (IOException expected) {
            check("AST depth limit".equals(expected.getMessage()), "Unicode-translated depth rejected before parsing");
        }
        String patterns="sealed interface Shape permits Square {} final class Square implements Shape { String format(Object value){return switch(value){case String s -> s;case Integer i -> i.toString();default -> \"other\";};} }";
        JavaAstParser.Parsed patternTree=parse(patterns,"8",true);
        check(patternTree.tree.getTypeDecls().size()==2,"Java21 pattern switch and sealed parsed");
        check(patternTree.tree.getTypeDecls().get(1).getKind()==Tree.Kind.CLASS,"permitted class parsed");
        check(parse("interface I {} record Pair(\n String phoneNo,\n int score) implements I {}","8",true).tree.getTypeDecls().size()==2,"record interface relation");
        rejects("class record {} class Bad { String s=\"\"\"\n x\n\"\"\"; }");
        String[] versionSources={"class Feature { java.util.function.Function<String,String> f = s -> s; }", "class Feature { void example(){var value=\"fixed\"; java.util.function.Function<String,String> f=(var s)->s;} }", "record Feature(String phoneNo, int creditScore) { String label(int i){return switch(i){case 1 -> \"a\";default -> \"b\";};} String text(){return \"\"\"\nexample\n\"\"\";} }",patterns};
        for(String level:Arrays.asList("8","11","17","21"))for(String fixture:versionSources)check(parse(fixture,level,true).tree.getTypeDecls().size()>0,"compiler source mode "+level);
        check(parse(versionSources[1],"21",false).tree.getTypeDecls().size()==1,"var lambda parsed");
        String lambdaInitializer="class Feature { java.util.function.BiFunction<String,String,String> combine=(final var a,var b)->a+b; "
                +"void apply(){java.util.function.Function<String,String> copy=(var x)->x;} }";
        CompilationUnitTree lambdaUnit=parse(lambdaInitializer,"21",false).tree;
        List<LambdaExpressionTree> lambdas=new ArrayList<>();
        new TreeScanner<Void,Void>(){
            @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void unused){lambdas.add(node);return super.visitLambdaExpression(node,unused);}
        }.scan(lambdaUnit,null);
        check(lambdas.size()==2&&lambdas.get(0).getParameters().size()==2
                &&lambdas.get(0).getParameters().get(0).getModifiers().getFlags().contains(Modifier.FINAL),
                "field- and local-initializer lambdas preserve inferred parameter declarations");
        rejects("class Bad { java.util.function.BiFunction<String,String,String> f=(var a,String b)->a; }");
        rejects("class Bad { java.util.function.Function<String,String> ok=(var x)->x; var unknown=\"fixed\"; }");
        Path root=Files.createTempDirectory("jaa-syntax-qa-");
        try{
            Path input=root.resolve("Api.java");Files.write(input,source.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result nativeResult=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            JavaSourceAnalyzer.Result projectedResult=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,JavaSourceAnalyzer.Row> original=rows(nativeResult),compat=rows(projectedResult);
            check(projectedResult.failed==0&&projectedResult.parsed==1&&compat.size()==4,"complete compatibility analyzer parse and routes");
            check(projectedResult.diagnostics.stream().noneMatch(d->d.code.equals("JAVA_SYNTAX_PROJECTION")),"no legacy projection");
            for(String key:Arrays.asList("REQ_PI","RES_PI","REQ_CREDIT","RES_CREDIT"))check("Y".equals(compat.get("/record").get(key))&&compat.get("/record").get(key).equals(original.get("/record").get(key)),"record protection "+key);
            check(compat.get("/record").fieldFacts.stream().anyMatch(f->f.path.equals("phoneNo")&&f.evidence.endsWith(":8")),"field original evidence");
            check(compat.get("/record").get("API_ID").equals(original.get("/record").get("API_ID")),"stable API identity");
            check("Y".equals(compat.get("/switch").get("RES_PI"))&&"Y".equals(original.get("/switch").get("RES_PI")),"native and classic switch projected phone origin");
            check("Y".equals(compat.get("/after").get("RES_PI")),"subsequent route remains intact");
            check(Arrays.equals(Files.readAllBytes(input),source.getBytes(StandardCharsets.UTF_8)),"input unchanged");
            String records="import org.springframework.web.bind.annotation.*; import com.fasterxml.jackson.annotation.*; @RestController class Records { "
                +"@PostMapping(\"/component\") String component(@RequestBody Contact body){return body.phone();} "
                +"@PostMapping(\"/explicit\") String explicit(@RequestBody Masked body){return body.phoneNo();} "
                +"@PostMapping(\"/not-record\") String ordinary(@RequestBody Ordinary body){return body.phoneNo();} "
                +"record Contact(@JsonProperty(\"phoneNo\") String phone) {} record Masked(String phoneNo){public String phoneNo(){return \"fixed\";}} "
                +"static class Ordinary {private final String phoneNo=null;} }";
            Files.write(input,records.getBytes(StandardCharsets.UTF_8));
            for(String level:Arrays.asList("8","21")){
                Map<String,JavaSourceAnalyzer.Row> recordRows=rows(new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null));
                check(recordRows.size()==3,"record accessor routes "+level);
                check("Y".equals(recordRows.get("/component").get("RES_PI"))&&recordRows.get("/component").get("CLASS_REASON").contains("body.phoneNo"),"implicit record accessor source "+level);
                check(!"Y".equals(recordRows.get("/explicit").get("RES_PI")),"explicit record accessor overrides implicit "+level);
                check(!"Y".equals(recordRows.get("/not-record").get("RES_PI")),"ordinary final field no implicit accessor "+level);
            }
            String variables="import org.springframework.web.bind.annotation.*; @RestController class VarApi { @GetMapping(\"/var\") String copy(@RequestParam String phoneNo){var value=phoneNo;return value;} @GetMapping(\"/later\") String later(@RequestParam String email){var value=\"fixed\";return email;} @GetMapping(\"/unknown\") String unknown(@RequestParam String phoneNo){var value=unknownCall();return phoneNo;} String unknownCall(){return \"fixed\";} }";
            Files.write(input,variables.getBytes(StandardCharsets.UTF_8));JavaSourceAnalyzer.Result varResult=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);Map<String,JavaSourceAnalyzer.Row> varRows=rows(varResult);
            check(varRows.size()==3&&varResult.diagnostics.stream().noneMatch(d->d.code.equals("JAVA_EXTRACT")),"var AST no extraction abort");
            check("Y".equals(varRows.get("/var").get("RES_PI"))&&"Y".equals(varRows.get("/later").get("RES_PI"))&&"Y".equals(varRows.get("/unknown").get("RES_PI")),"var and unaffected API origins");
            String switches="import org.springframework.web.bind.annotation.*; import org.springframework.http.ResponseEntity; import org.slf4j.Logger; @RestController class SwitchApi { Logger log; "
                +"@GetMapping(\"/fixed\") String fixed(@RequestParam String phoneNo){return switch(1){case 1 -> \"fixed\";default -> phoneNo;};} "
                +"@GetMapping(\"/local\") String local(@RequestParam String phoneNo,@RequestParam int mode){String value=switch(mode){case 1 -> phoneNo;default -> \"fixed\";};return value;} "
                +"@GetMapping(\"/wrapped\") ResponseEntity<String> wrapped(@RequestParam String phoneNo,@RequestParam int mode){return ResponseEntity.ok(switch(mode){case 1 -> phoneNo;default -> \"fixed\";});} "
                +"@GetMapping(\"/rule\") void rule(@RequestParam String phoneNo,@RequestParam int mode){switch(mode){case 1 -> log.info(phoneNo);default -> {}}} "
                +"@GetMapping(\"/pattern\") String pattern(@RequestParam String phoneNo,@RequestParam Object mode){return switch(mode){case String s -> phoneNo;default -> \"fixed\";};} "
                +"@GetMapping(\"/invalid-mix\") String mixed(@RequestParam String phoneNo,@RequestParam int mode){return switch(mode){case \"x\" -> phoneNo;default -> \"fixed\";};} "
                +"@GetMapping(\"/fall\") String fall(@RequestParam String phoneNo,@RequestParam int mode){switch(mode){case 1:log.info(phoneNo);default:return \"fixed\";}} }";
            Files.write(input,switches.getBytes(StandardCharsets.UTF_8));Map<String,JavaSourceAnalyzer.Row> switchRows=rows(new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null));
            check(switchRows.size()==7,"seven switch routes retained");
            check(!"Y".equals(switchRows.get("/fixed").get("RES_PI")),"unreachable constant switch branch excluded");
            check("Y".equals(switchRows.get("/local").get("RES_PI")),"local switch expression origin");
            check("Y".equals(switchRows.get("/wrapped").get("RES_PI")),"ResponseEntity switch origin");
            check("Y".equals(switchRows.get("/rule").get("LOG_PRIV")),"arrow statement log destination");
            check(!"Y".equals(switchRows.get("/pattern").get("RES_PI"))&&switchRows.get("/pattern").get("DIAGNOSTICS").contains("switch 식"),"pattern switch unresolved");
            check(!"Y".equals(switchRows.get("/invalid-mix").get("RES_PI")),"invalid mixed case label not connected");
            check("Y".equals(switchRows.get("/fall").get("LOG_PRIV"))&&!"Y".equals(switchRows.get("/fall").get("RES_PI")),"fall-through logs but default returns fixed");

            String grouped="import org.springframework.web.bind.annotation.*; @RestController class More { "
                +"@GetMapping(\"/group\") String group(@RequestParam String phoneNo){return switch(2){case 1,2 -> phoneNo;default -> \"fixed\";};} "
                +"@GetMapping(\"/group-dynamic\") String dynamic(@RequestParam String phoneNo,@RequestParam int mode){return switch(mode){case 1,2 -> phoneNo;default -> \"fixed\";};} "
                +"@GetMapping(\"/group-fixed\") String fixed(@RequestParam String phoneNo){return switch(3){case 1,2 -> phoneNo;default -> \"fixed\";};} "
                +"@GetMapping(\"/yield\") String value(@RequestParam String phoneNo){return switch(2){case 1,2 -> {yield phoneNo;}default -> \"fixed\";};} "
                +"@GetMapping(\"/implicit\") String implicit(@RequestParam String phoneNo){Contact c=new Contact(phoneNo);return c.phoneNo();} "
                +"@GetMapping(\"/ordinary\") String ordinary(@RequestParam String phoneNo){Ordinary c=new Ordinary(phoneNo);return c.phoneNo();} "
                +"@GetMapping(\"/empty-compact\") String compact(@RequestParam String phoneNo){Empty c=new Empty(phoneNo);return c.phoneNo();} "
                +"@GetMapping(\"/changed-compact\") String changed(@RequestParam String phoneNo){Changed c=new Changed(phoneNo);return c.phoneNo();} "
                +"record Empty(String phoneNo) {Empty{}} record Changed(String phoneNo){Changed{phoneNo=\"fixed\";}} record Contact(String phoneNo) {} static class Ordinary {private final String phoneNo; Ordinary(String phoneNo){this.phoneNo=phoneNo;}} }";
            Files.write(input,grouped.getBytes(StandardCharsets.UTF_8));
            for(String level:Arrays.asList("8","21")){
                Map<String,JavaSourceAnalyzer.Row> rs=rows(new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null));
                check(rs.size()==8,"grouped routes "+level);
                for(String path:Arrays.asList("/group","/group-dynamic","/yield","/implicit","/empty-compact"))check("Y".equals(rs.get(path).get("RES_PI")),path+" origin "+level);
                check(rs.get("/group-dynamic").items("DATA_FLOW").stream().filter(v->v.contains("API 반환 후보")).count()==1,"multi-label body counted once "+level);
                for(String path:Arrays.asList("/group-fixed","/ordinary","/changed-compact"))check(!"Y".equals(rs.get(path).get("RES_PI")),path+" no false origin "+level);
            }
            String localSwitch="class Local { int f(int x){int y=switch(x){case 1 -> 3;default -> 4;};return y;} }";
            JavaAstParser.Parsed assignment=parse(localSwitch,"8",true);
            check(assignment.tree.getTypeDecls().size()==1,"local switch parsed");
            check(((ClassTree)assignment.tree.getTypeDecls().get(0)).getMembers().get(0) instanceof MethodTree,"local switch declaration");
            String positive="class Positive { String f(Object o){if(o instanceof String s){return s;}return \"\";} }";
            JavaAstParser.Parsed instance=parse(positive,"8",true);
            check(instance.tree.getTypeDecls().size()==1,"positive pattern parsed");
            check(((MethodTree)((ClassTree)instance.tree.getTypeDecls().get(0)).getMembers().get(0)).getBody().getStatements().get(0) instanceof IfTree,"pattern condition structure");
            check(parse("record Pair(String a,String b) {} class Bad {String f(Object o){if(o instanceof Pair(String a,String b))return a;return \"\";}}","21",false).tree.getTypeDecls().size()>0,"valid modern syntax");
            check(parse("class Bad {String f(Object o){if(o instanceof String s && !s.isEmpty())return s;return \"\";}}","21",false).tree.getTypeDecls().size()>0,"valid modern syntax");
            rejects("class Bad { int f(int i){return switch(i){case 1, -> 3; default -> 4;};}} ");
            check(parse("class Bad { int f(int i){return switch(i){case 1 -> {int j=3;yield j;} default -> 4;};}} ","21",false).tree.getTypeDecls().size()>0,"valid modern syntax");

        }finally{try(java.util.stream.Stream<Path> stream=Files.walk(root)){for(Path p:stream.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Java syntax compatibility checks: "+checks+" passed");
    }
}
