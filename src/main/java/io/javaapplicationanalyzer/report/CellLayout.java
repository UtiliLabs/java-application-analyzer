package io.javaapplicationanalyzer.report;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Excel 출력기의 공통 셀 배치 정책이다.
 * 한글 및 긴 문자열에 대해 보수적으로 표시 폭을 추정하고, 행 높이 한계를 넘는 내용은
 * 원문 손실 없이 여러 조각으로 분리한다. 실제 글꼴 렌더링 검증을 대체하지 않는다.
 */
public final class CellLayout {
    public static final int MAX_LINES = 18;
    public static final int MAX_HEIGHT_PT = 390;
    private static final int LINE_HEIGHT_PT = 20;
    private static final int PADDING_PT = 24;

    /** 정적 배치 도구이므로 인스턴스를 만들지 않는다. */
    private CellLayout() { }

    /**
     * 셀의 논리적 표시 폭을 기준으로 원문을 분할한다.
     * @param text 원문(줄바꿈 포함)
     * @param widthUnits 보수적 영문 문자 기준 표시 폭(12~100)
     * @return 순서대로 연결하면 원문과 동일한 조각
     */
    public static List<Chunk> plan(String text, int widthUnits) {
        List<Chunk> result = new ArrayList<>();
        scan(text,widthUnits,result);
        return Collections.unmodifiableList(result);
    }
    static int count(String text,int widthUnits){
        return scan(text,widthUnits,null);
    }
    private static int scan(String text,int widthUnits,List<Chunk> result){
        Objects.requireNonNull(text, "text");
        if (widthUnits < 12 || widthUnits > 100) {
            throw new IllegalArgumentException("widthUnits: 12~100");
        }
        int count=1;
        int from = 0;
        int lines = 1;
        int breaks=0;
        int width = 0;
        int itemStart=0,itemLines=0;
        for (int i = 0; i < text.length();) {
            int cp = text.codePointAt(i);
            int chars = Character.charCount(cp);
            int unit = displayWidth(cp);
            // CRLF는 하나의 줄바꿈으로 처리하고 원래 문자를 그대로 보존한다.
            if (cp == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                chars = 2;
            }
            boolean newline = cp == '\r' || cp == '\n';
            int nextLines = lines + ((newline || width + unit > widthUnits) ? 1 : 0);
            // 높이 한계와 Excel 문자 수 제한을 동시에 만족시킨다.
            if (i > from && (nextLines>MAX_LINES||(newline&&breaks==253)||i-from+chars>CellText.EXCEL_MAX)) {
                if(itemStart>from&&(itemLines>1||!newline)){
                    i=itemStart;
                    lines=itemLines;
                }
                count++;
                if(result!=null)result.add(new Chunk(text.substring(from, i), lines));
                from = i;
                lines = 1;
                breaks=0;
                width = 0;
                continue;
            }
            if (newline) {
                breaks++;
                width = 0;
                itemStart=i+chars;
                itemLines=nextLines;
            } else if (nextLines > lines) {
                width = unit;
            } else {
                width += unit;
            }
            lines = nextLines;
            i += chars;
        }
        if(result!=null)result.add(new Chunk(text.substring(from), lines));
        return count;
    }

    /** 한글과 비ASCII는 넓게 계산하고 탭은 네 칸을 예약한다. */
    private static int displayWidth(int cp) {
        if (cp == '\n' || cp == '\r') return 0;
        if (cp == '\t') return 8;
        if(cp=='W'||cp=='M')return 2;
        int type=Character.getType(cp);
        if(type==Character.NON_SPACING_MARK||type==Character.ENCLOSING_MARK||type==Character.FORMAT)return 0;
        return cp < 128 ? 1 : 2;
    }

    /**
     * 분할한 셀의 원문과 렌더러가 사용할 권장 높이를 제공한다.
     * 여러 컬럼이 있는 행의 높이는 해당 조각 높이 중 최댓값을 선택한다.
     */
    public static final class Chunk {
        public final String text;
        public final int estimatedLines;
        public final int heightPt;

        /** 실제 글꼴 오차를 감안하여 높이 여유를 확보한다. */
        private Chunk(String text, int lines) {
            this.text = text;
            this.estimatedLines = lines;
            this.heightPt = Math.min(MAX_HEIGHT_PT, Math.max(34, lines * LINE_HEIGHT_PT + PADDING_PT));
        }
    }
}
