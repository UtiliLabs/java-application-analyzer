package io.javaapplicationanalyzer.cli;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;


/** 실제 CLI와 제품 격리 로더의 AST 연결을 검증한다. JDK 21 시험은 Java 8 실환경 검증을 대체하지 않는다. */
public final class LauncherTest {
    private static int checks;
    private static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);checks++;}
    public static void main(String[] args)throws Exception{
        Path temp=Files.createTempDirectory("jaa-launcher-").toRealPath();
        ClassLoader old=Thread.currentThread().getContextClassLoader();
        try{
            StringWriter out=new StringWriter(),err=new StringWriter();
            check(Launcher.run(new String[]{"-v"},new PrintWriter(out),new PrintWriter(err))==0&&out.toString().contains("JAA"),"direct version");
            Path source=Files.createDirectory(temp.resolve("source"));
            Files.write(source.resolve("Api.java"),"import org.springframework.web.bind.annotation.*; @RestController class Api { @GetMapping(\"/health\") String get(){return null;} }".getBytes(StandardCharsets.UTF_8));
            Path result=temp.resolve("result");out=new StringWriter();err=new StringWriter();
            int status=Launcher.run(new String[]{"-s",source.toString(),"-o",result.toString(),"-f","json"},new PrintWriter(out),new PrintWriter(err));
            check(status==3&&Files.isRegularFile(result.resolve("manifest.json")),"embedded parser product analysis");
            String manifest=new String(Files.readAllBytes(result.resolve("manifest.json")),StandardCharsets.UTF_8);
            check(manifest.contains("\"apiCount\":1"),"embedded AST actual route");
            check(Thread.currentThread().getContextClassLoader()==old,"context restored");
            check(err.toString().isEmpty(),"no launcher errors");
            String phrase="한글 출력 / English";
            for(String name:Arrays.asList("UTF-8","MS949","EUC-KR")){
                ByteArrayOutputStream bytes=new ByteArrayOutputStream();PrintStream stream=new PrintStream(bytes,true,name);
                PrintWriter auto=ConsoleOutput.writer(stream,null);auto.print(phrase);auto.flush();
                check(Arrays.equals(bytes.toByteArray(),phrase.getBytes(name)),"AUTO uses stream charset "+name);
                bytes.reset();PrintWriter explicit=ConsoleOutput.writer(stream,StandardCharsets.UTF_8);explicit.print(phrase);explicit.flush();
                check(Arrays.equals(bytes.toByteArray(),phrase.getBytes(StandardCharsets.UTF_8)),"explicit console charset independent "+name);
            }
            System.out.println("Launcher checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(temp)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
