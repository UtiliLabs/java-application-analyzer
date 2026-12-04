package io.javaapplicationanalyzer.cli;

import io.javaapplicationanalyzer.analysis.AnalysisPipeline;
import java.io.PrintWriter;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** 실행 단계와 실제 처리 건수를 출력하고 긴 단계에서는 같은 완료율로 상태를 갱신한다. */
final class AnalysisProgress implements AnalysisPipeline.Observer, AutoCloseable {
    private static final long UPDATE_INTERVAL = TimeUnit.SECONDS.toNanos(5);
    private final PrintWriter out;
    private final long start = System.nanoTime();
    private final int total;
    private final ScheduledExecutorService timer;
    private int done;
    private String stage;
    private String lastStarted = "분석 준비";
    private long lastUpdate;
    private int parsed;
    private int failed;
    private int javaFiles = -1;

    /** 전체 단계 수는 실행 경로를 결정한 후 고정한다. */
    AnalysisProgress(PrintWriter out, int total) {
        this.out = out;
        this.total = total;
        timer = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread worker = new Thread(task, "jaa-progress");
            worker.setDaemon(true);
            return worker;
        });
        timer.scheduleAtFixedRate(this::heartbeat, 1, 1, TimeUnit.SECONDS);
    }

    @Override public synchronized void start(String stage) {
        this.stage = stage;
        lastStarted = stage;
        javaFiles = -1;
        print(stage, "처리 중");
    }

    /** 실패 처리에서 입력에 의존하지 않는 마지막 단계 이름을 사용한다. */
    synchronized String lastStarted() { return lastStarted; }

    @Override public synchronized void javaFiles(int parsed, int failed, int total) {
        this.parsed = parsed;
        this.failed = failed;
        javaFiles = total;
    }

    /** 단계 완료 후 누적 경과 시간과 확인된 건수만 출력한다. */
    @Override public synchronized void complete(String stage, String count) {
        if (done >= total) throw new IllegalStateException("progress overflow");
        done++;
        this.stage = null;
        print(stage, count);
    }

    private synchronized void heartbeat() {
        if (stage == null || System.nanoTime() - lastUpdate < UPDATE_INTERVAL) return;
        String count = javaFiles < 0 ? "" : " / 파일 " + (parsed + failed) + "/" + javaFiles
                + " (파싱 " + parsed + ", 실패·제한 " + failed + ")";
        print(stage, "처리 중" + count);
    }

    private void print(String stage, String count) {
        lastUpdate = System.nanoTime();
        long elapsed = TimeUnit.NANOSECONDS.toMillis(lastUpdate - start);
        out.printf(Locale.ROOT, "[진행 %d/%d · %d%% · %dms] %s%s%n", done, total, done * 100 / total, elapsed, stage, count.isEmpty() ? "" : " / " + count);
        out.flush();
    }

    /** 취소와 실패 시에도 상태 출력 작업을 종료한다. */
    @Override public synchronized void close() {
        stage = null;
        timer.shutdownNow();
    }
}
