package io.javaapplicationanalyzer.model;

import java.io.IOException;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.IntSupplier;

/** JVM의 정상 종료 요청을 현재 명령행 실행의 협력적 취소에 연결한다. */
public final class RunCancellation {
    private static final ThreadLocal<RunCancellation> CURRENT = new ThreadLocal<>();
    private final CountDownLatch finished = new CountDownLatch(1);
    private volatile boolean requested;

    private RunCancellation() { }

    public static int runCli(IntSupplier command) {
        RunCancellation run = new RunCancellation();
        Thread worker = Thread.currentThread();
        Runtime runtime = Runtime.getRuntime();
        Thread hook = new Thread(() -> run.cancelAndAwait(worker), "jaa-cancel");
        runtime.addShutdownHook(hook);
        CURRENT.set(run);
        try {
            return command.getAsInt();
        } finally {
            CURRENT.remove();
            run.finished.countDown();
            try {
                runtime.removeShutdownHook(hook);
            } catch (IllegalStateException shutdownInProgress) {
                // 진행 중인 JVM 종료는 작업 스레드의 자원 해제가 끝난 뒤 계속된다.
            }
        }
    }

    private void cancelAndAwait(Thread worker) {
        synchronized (this) {
            if (finished.getCount() == 0) return;
            requested = true;
            worker.interrupt();
        }
        try {
            if (!finished.await(10, TimeUnit.SECONDS)) {
                System.err.println("JAA_OUTPUT_CLEANUP: Cleanup timed out. Check the output directory and retry using a new directory.");
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            System.err.println("JAA_OUTPUT_CLEANUP: Cleanup interrupted. Check the output directory.");
        }
    }

    public static boolean cancelled() {
        RunCancellation run = CURRENT.get();
        return Thread.currentThread().isInterrupted() || run != null && run.requested;
    }

    public static void check() {
        if (cancelled()) throw new CancellationException();
    }

    @FunctionalInterface
    public interface Publication {
        void publish() throws IOException;
    }

    /** 취소와 완료 표식 이동을 직렬화한다. 이 경계 안에는 단일 파일 이동만 둔다. */
    public static void publish(Publication action) throws IOException {
        RunCancellation run = CURRENT.get();
        if (run == null) {
            check();
            action.publish();
        } else {
            synchronized (run) {
                check();
                action.publish();
            }
        }
    }
}
