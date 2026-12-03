package io.javaapplicationanalyzer.cli;

import io.javaapplicationanalyzer.model.RunCancellation;
import java.io.PrintWriter;

/** Single JAR entry point. The embedded parser does not require a JDK compiler or a custom loader. */
public final class Launcher {
    private Launcher() {}
    public static void main(String[] args){System.exit(RunCancellation.runCli(() -> ConsoleOutput.run(args,Launcher::run)));}
    public static int run(String[] args,PrintWriter out,PrintWriter err){
        try{return JaaCli.run(args,out,err);}
        catch(LinkageError ex){err.println("JAA_RUNTIME_LINK: 배포 JAR 및 실행 Java 버전을 확인하세요.");return 4;}
    }
}
