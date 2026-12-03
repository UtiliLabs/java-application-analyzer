package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.report.ReportIntegrity;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 실제 CLI 산출물 및 변조 manifest의 읽기 전용 검증. */
public final class ReportIntegrityTest {
    private static int checks;
    private static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
    private static int cli(String...args){return JaaCli.run(args,new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));}
    private static void write(Path p,String text)throws IOException{Files.write(p,text.getBytes(StandardCharsets.UTF_8));}
    /** 생성·누락·변경·중복·경로 이탈 및 기존 결과 보존을 독립 검사한다. */
    public static void main(String[] args)throws Exception{
        Path temp=Files.createTempDirectory("jaa-integrity").toRealPath();
        try{
            Path source=Files.createDirectory(temp.resolve("source")),output=temp.resolve("한글 report");
            write(source.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; @RestController class Api{@GetMapping(\"/ok\") String ok(){return \"ok\";}}");
            check(cli("--source",source.toString(),"--output",output.toString(),"--format","json")==3,"analysis remains partial");
            ReportIntegrity.Result valid=ReportIntegrity.verify(output);
            check(valid.matches()&&valid.expected>=3&&valid.analysisStatus.equals("PARTIAL"),"valid files and partial status");
            check(cli("--verify-report",output.toString())==0,"verify independent exit");
            Path manifest=output.resolve("manifest.json"),log=output.resolve("analysis.log");
            byte[] raw=Files.readAllBytes(manifest),original=Files.readAllBytes(log);
            String json=new String(raw,StandardCharsets.UTF_8);
            write(log,"edited");check(cli("--verify-report",output.toString())==3,"changed file");
            check(Arrays.equals(Files.readAllBytes(log),"edited".getBytes(StandardCharsets.UTF_8)),"no repair writes");
            Files.delete(log);check(cli("--verify-report",output.toString())==3,"missing file");
            Files.write(log,original);check(ReportIntegrity.verify(output).matches(),"restored file");
            write(manifest,json.replace("analysis.log","../source/Api.java"));check(cli("--verify-report",output.toString())==2,"traversal rejected");
            write(manifest,json.replace("analysis.log","diagnostics.json"));check(cli("--verify-report",output.toString())==2,"duplicate name rejected");
            write(manifest,json.replace("analysis.log","Diagnostics.JSON"));check(cli("--verify-report",output.toString())==2,"case insensitive duplicate rejected");
            write(manifest,"{\"status\":\"PARTIAL\",\"outputs\":[]}");check(cli("--verify-report",output.toString())==2,"empty manifest rejected");
            // 상세 계약 §16: 명세 오류, 파일명 경계 및 크기 제한은 읽기 전에 거부한다.
            for(String invalid:Arrays.asList(
                    json.replace("analysis.log","CON.txt"),json.replace("analysis.log","a."),
                    json.replace("analysis.log","sub/analysis.log"),json.replace("analysis.log","manifest.json"),
                    json.replaceFirst("(\"sha256\":\")[a-f0-9]{64}","$1not-a-sha256"),json.replace("PARTIAL","UNKNOWN"),
                    "{\"status\":\"PARTIAL\",\"status\":\"PARTIAL\",\"outputs\":[]}",
                    "{\"status\":\"PARTIAL\",\"outputs\":[null]}","[]")){
                write(manifest,invalid);check(cli("--verify-report",output.toString())==2,"malformed manifest rejected");
            }
            Files.write(manifest,new byte[]{(byte)0xc3,0x28});check(cli("--verify-report",output.toString())==2,"invalid UTF-8");
            Files.write(manifest,new byte[10485761]);check(cli("--verify-report",output.toString())==2,"10 MiB manifest bound");
            Files.delete(manifest);check(cli("--verify-report",output.toString())==2,"missing manifest");
            Files.write(manifest,raw);check(cli("--verify-report",output.toString())==0,"original manifest restored");
            check(cli("--verify-report",temp.resolve("missing").toString())==2,"missing directory");
            // Windows 링크 생성 권한이 없는 경우는 별도로 미검증으로 보고한다.
            boolean symlink=false;Path linked=output.resolve("analysis.log");Files.delete(linked);
            try{Files.createSymbolicLink(linked,source.resolve("Api.java"));symlink=true;}catch(IOException|UnsupportedOperationException|SecurityException e){System.out.println("Report integrity symlink check: SKIP (platform permission)");}
            if(symlink){check(cli("--verify-report",output.toString())==3,"symlink rejected");Files.delete(linked);}
            Files.write(log,original);
            check(ReportIntegrity.verify(output).matches(),"final restore");
            // 목록 외 파일은 일반 검증 범위가 아니며 원본도 수정하지 않는다.
            Path extra=output.resolve("user-note.txt");write(extra,"keep");
            check(cli("--verify-report",output.toString())==0&&Arrays.equals(Files.readAllBytes(extra),"keep".getBytes(StandardCharsets.UTF_8)),"unlisted user file untouched");
            Path alias=temp.resolve("alias");boolean dirLink=false;
            try{Files.createSymbolicLink(alias,output);dirLink=true;}catch(IOException|UnsupportedOperationException|SecurityException e){System.out.println("Report integrity root symlink check: SKIP (platform permission)");}
            if(dirLink){check(cli("--verify-report",alias.toString())==2,"root symlink rejected");Files.delete(alias);}
            Path parentAlias=temp.resolve("parent-alias");boolean parentLink=false;
            try{Files.createSymbolicLink(parentAlias,temp);parentLink=true;}catch(IOException|UnsupportedOperationException|SecurityException e){System.out.println("Report integrity parent symlink check: SKIP (platform permission)");}
            if(parentLink){check(cli("--verify-report",parentAlias.resolve(output.getFileName()).toString())==2,"parent symlink rejected");Files.delete(parentAlias);}
            Map<Path,byte[]> snapshot=new LinkedHashMap<>();
            try(DirectoryStream<Path> stream=Files.newDirectoryStream(output)){for(Path f:stream)snapshot.put(f,Files.readAllBytes(f));}
            check(cli("--verify-report",output.toString())==0,"all output files verified");
            for(Map.Entry<Path,byte[]> f:snapshot.entrySet())check(Arrays.equals(f.getValue(),Files.readAllBytes(f.getKey())),"verify read-only "+f.getKey().getFileName());

            System.out.println("Report integrity checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(temp)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
