package io.javaapplicationanalyzer.model;

/** 정적 분석 근거의 신뢰 상태. 운영 상태를 의미하지 않는다. */
public enum Confidence { CONFIRMED, INFERRED, PARTIAL, UNRESOLVED, UNSUPPORTED }
