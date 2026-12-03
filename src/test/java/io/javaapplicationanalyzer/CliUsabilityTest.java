package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.cli.JaaCli;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 긴 옵션과 짧은 옵션의 동등성, 입력 오류 및 실제 산출물 생성 검증. */
public final class CliUsabilityTest {
    private static int checks;
    private static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
    private static final class Result {
        final int code; final String out,err;
        Result(String...args){StringWriter o=new StringWriter(),e=new StringWriter();code=JaaCli.run(args,new PrintWriter(o),new PrintWriter(e));out=o.toString();err=e.toString();}
    }
    /** 공백·한글 경로 및 짧은 옵션 혼용도 실제 CLI로 시험한다. */
    public static void main(String[] args)throws Exception {
        Path temp=Files.createTempDirectory("jaa-cli-한글 ").toRealPath();
        try {
            Path src=Files.createDirectory(temp.resolve("입력 프로젝트")),output=temp.resolve("검토 결과");
            Files.write(src.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; @RestController class Api{@GetMapping(\"/ok\") String ok(){return \"ok\";}}".getBytes(StandardCharsets.UTF_8));
            Result help=new Result("-h"),longHelp=new Result("--help");
            check(help.code==0&&help.out.equals(longHelp.out)&&help.err.isEmpty()&&longHelp.err.isEmpty(),"help equivalence");
            for(String key:Arrays.asList("-s, --source","-o, --output","-b, --base-url","-n, --dry-run","-f, --format","-r, --report","-e, --encoding","-p, --profile","-c, --config","--verify-report","--global-config","--fail-on"))check(help.out.contains(key),"help describes "+key);
            check(new Result("-v").out.equals(new Result("--version").out),"version equivalence");
            Result shortPreview=new Result("-s",src.toString(),"-n","-o",output.toString());
            Result longPreview=new Result("--source",src.toString(),"--dry-run","--output",output.toString());
            check(shortPreview.code==0&&longPreview.code==0&&shortPreview.out.contains("JAVA Api.java")&&longPreview.out.contains("JAVA Api.java"),"preview equivalence");
            check(!Files.exists(output),"preview does not write");
            for(String[] invalid:new String[][]{{"-s"},{"-s","-n"},{"-s",src.toString(),"--source",src.toString()},{"-s",src.toString(),"-n","--dry-run"},{"-s",src.toString(),"-o","-f"},{"-s",src.toString(),"-z"},{"-s",src.toString(),"-h"},{"-sn",src.toString()},{"--verify-report","-h"},{"-s",""}})check(new Result(invalid).code==2,"invalid options "+Arrays.toString(invalid));
            check(!Files.exists(output),"invalid options never create output");
            Path config=temp.resolve("설정 파일.yml");
            check(new Result("--init-config","-o",config.toString()).code==0&&Files.isRegularFile(config),"short config output");
            check(new Result("--init-config","-o",config.toString()).code==2,"no overwrite");
            Result analysis=new Result("-s",src.toString(),"--output",output.toString(),"-f","json,postman","-r","all","-b","http://localhost:8080","-e","UTF-8","-p","test","-c",config.toString());
            check(analysis.code==3,"mixed options partial status");
            check(Files.isRegularFile(output.resolve("analysis-result.json"))&&Files.isRegularFile(output.resolve("postman_collection.json")),"requested outputs exist");
            check(!Files.exists(output.resolve("01-API-Analysis.xlsx")),"format selection respected");
            String manifest=new String(Files.readAllBytes(output.resolve("manifest.json")),StandardCharsets.UTF_8);
            Map<?,?> metadata=(Map<?,?>)io.javaapplicationanalyzer.config.JsonReader.parse(manifest);
            check(BuildInfo.REVISION.equals(metadata.get("developmentRevision"))&&BuildInfo.version().equals(metadata.get("analyzerVersion")),"manifest version matches CLI");
            check(BuildInfo.REPORT_SCHEMA.equals(metadata.get("schemaVersion")),"compatible schema identifier");
            check(new Result("--verify-report",output.toString()).code==0,"output verification");
            check(new Result("-s",src.toString(),"-o",output.toString()).code==2,"existing results preserved");
            System.out.println("CLI usability checks: "+checks+" passed");
        } finally {try(java.util.stream.Stream<Path> walk=Files.walk(temp)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
