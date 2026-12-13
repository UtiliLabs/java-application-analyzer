package io.javaapplicationanalyzer.analysis;

/** 선언 및 호출 탐색이 공유하는 실행별 한도. */
final class ResolutionLimits {
    final int maxCallDepth;
    final int maxPathsPerEntry;

    ResolutionLimits(int maxCallDepth,int maxPathsPerEntry){
        this.maxCallDepth=maxCallDepth;
        this.maxPathsPerEntry=maxPathsPerEntry;
    }
}
