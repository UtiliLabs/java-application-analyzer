package io.javaapplicationanalyzer.cli;

import io.javaapplicationanalyzer.model.RunCancellation;
import java.io.PrintWriter;
import java.util.concurrent.CancellationException;

/** Single JAR entry point. The embedded parser does not require a JDK compiler or a custom loader. */
public final class Launcher {
    private Launcher() {}
    public static void main(String[] args) {
        int status;
        try {
            status = RunCancellation.runCli(() -> ConsoleOutput.run(args, Launcher::run));
        } catch (RuntimeException ex) {
            status = failure(ex, "CLI 초기화", ConsoleOutput.writer(System.err, ConsoleOutput.fallback(true)));
        }
        System.exit(status);
    }

    /** 실행형 JAR와 프로세스 내 CLI 호출이 같은 종료 계약을 사용한다. */
    public static int run(String[] args, PrintWriter out, PrintWriter err) {
        return runCommand(JaaCli::execute, args, out, err);
    }

    static int runCommand(ConsoleOutput.Command command, String[] args, PrintWriter out, PrintWriter err) {
        try { return command.run(args, out, err); }
        catch (RuntimeException ex) { return failure(ex, "CLI 명령 처리", err); }
        catch (LinkageError ex) {
            err.println("JAA_RUNTIME_LINK: 배포 JAR 및 실행 Java 버전을 확인하세요.");
            return 4;
        }
    }

    /** 실패 단계는 제품이 정한 이름만 사용한다. 입력에서 유래할 수 있는 예외 메시지는 공개하지 않는다. */
    static int failure(RuntimeException ex, String stage, PrintWriter err) {
        JaaCli.reportCleanup(ex, err);
        if (ex instanceof CancellationException || RunCancellation.cancelled()) {
            err.println("JAA_CANCELLED: 분석 취소. 완료 표식이 없는 결과는 사용하지 마세요.");
            return 130;
        }
        err.println("JAA_FATAL: 내부 오류 / 단계 " + stage + ". 완료 표식이 없는 결과는 사용하지 마세요. 재현 조건을 확인하세요.");
        return 4;
    }
}
