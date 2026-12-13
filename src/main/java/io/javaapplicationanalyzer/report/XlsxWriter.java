package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.model.RunCancellation;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/**
 * 외부 의존성 없는 제한된 XLSX 출력 기반이다. 표 형태의 텍스트/정수만 기록하며,
 * 수식, 매크로, 외부 링크 및 사용자 입력에 의한 XML 삽입을 허용하지 않는다.
 * 제품 보고서의 분석 계약과 실제 Excel 시각 검증은 별도 인수 대상이다.
 */
public final class XlsxWriter {
    private static final String NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    private static final String REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    private static final String PKG = "http://schemas.openxmlformats.org/package/2006/relationships";
    private static final String XML = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";
    private static final int MAX_ROWS = 1048576;
    private static final int[] API_HEADER_STYLES={13,13,13,13,14,14,15,15,16,16,17,17,13,13,13,18,18,18};
    private static final String[] API_HEADER_COLORS={"203B53","285B70","23665E","355775","414E71","59616D"};
    private final int rowLimit;
    /** Excel의 실제 물리적 행 상한을 사용한다. */
    public XlsxWriter(){this(MAX_ROWS);}
    /** 소형 상한으로도 시트 분할의 정확성을 검증할 수 있다. */
    public XlsxWriter(int rowLimit){if(rowLimit<2||rowLimit>MAX_ROWS)throw new IllegalArgumentException("시트 행 상한");this.rowLimit=rowLimit;}
    /** 연속행의 물리적 개수를 예측한다. 실제 출력과 동일한 셀 배치 알고리즘을 사용한다. */
    private static int physicalRows(Sheet sheet,List<Object> row){
        int count=1;
        for(int i=0;i<row.size();i++){
            Column column=sheet.columns.get(i);
            count=Math.max(count,CellLayout.count(row.get(i).toString(),textWidth(column)));
        }
        return count;
    }
    private static boolean identity(Column column,ReportLanguage language){
        for(String title:Arrays.asList("API ID","진입점 ID","행 구분","HTTP Method","API 경로"))
            if(column.title.equals(language.text(title)))return true;
        return false;
    }
    static int textWidth(Column column){return textWidth(column.width);}
    static int textWidth(int width){return Math.max(12,width-5);}
    /** 기본 논리 시트는 유지하고 물리 상한에 도달할 때만 같은 스키마의 후속 시트를 만든다. */
    private List<Sheet> partition(List<Sheet> logical)throws IOException{
        List<Sheet> result=new ArrayList<>();for(Sheet sheet:logical){int used=3,part=1;List<List<Object>> rows=new ArrayList<>();for(List<Object> row:sheet.rows){int count=physicalRows(sheet,row);if(count>rowLimit-3)throw new IOException("단일 레코드의 물리적 행 상한 초과 — 원본 보존을 위해 중단");if((long)used+count>rowLimit){result.add(partSheet(sheet,part++,rows));rows=new ArrayList<>();used=3;}rows.add(row);used+=count;}result.add(partSheet(sheet,part,rows));}return result;
    }
    /** 분할 번호를 표시하며 Excel 시트명 31자 상한을 지킨다. */
    private static Sheet partSheet(Sheet original,int part,List<List<Object>> rows){String suffix=part==1?"":" ("+part+")";String name=original.name.substring(0,Math.min(original.name.length(),31-suffix.length()))+suffix;return new Sheet(name,original.title+suffix,original.notice,original.columns,rows,original.freezeColumns,original.language,original.compact);}


    /** 고정 컬럼의 표시명·너비·접기 그룹을 정의한다. 그룹은 0이면 고정 노출한다. */
    public static final class Column {
        public final String title;
        public final int width, group;
        /** 열 너비는 Excel 문자 단위이며 읽기 편의를 위해 12~100으로 제한한다. */
        public Column(String title, int width, int group) {
            this.title=Objects.requireNonNull(title);
            if(title.isEmpty() || width<12 || width>100 || group<0 || group>1) throw new IllegalArgumentException("컬럼 설정 오류");
            this.width=width; this.group=group;
        }
    }

    /** 한 시트의 스키마와 행을 정의한다. 첫 컬럼은 연속행에서 반복할 식별자이다. */
    public static final class Sheet {
        public final String name, title, notice;
        public final List<Column> columns;
        public final List<List<Object>> rows;
        public final int freezeColumns;
        public final ReportLanguage language;
        final boolean compact;
        final boolean[] filterKeys;
        /** 행 길이·시트명·고정 범위를 검증하고 호출자의 목록 수정 영향을 차단한다. */
        public Sheet(String name,String title,String notice,List<Column> columns,List<List<Object>> rows,int freezeColumns) {
            this(name,title,notice,columns,rows,freezeColumns,ReportLanguage.of("ko"));
        }
        public Sheet(String name,String title,String notice,List<Column> columns,List<List<Object>> rows,int freezeColumns,ReportLanguage language){
            this(name,title,notice,columns,rows,freezeColumns,language,false);
        }
        Sheet(String name,String title,String notice,List<Column> columns,List<List<Object>> rows,int freezeColumns,ReportLanguage language,boolean compact){
            this.compact=compact;
            this.language=Objects.requireNonNull(language);
            this.name=Objects.requireNonNull(name); this.title=Objects.requireNonNull(title); this.notice=Objects.requireNonNull(notice);
            if(name.isEmpty()||name.length()>31||name.matches(".*[\\\\/:?*\\[\\]].*")||name.startsWith("'")||name.endsWith("'")||columns.size()<2||columns.size()>16383||freezeColumns<1||freezeColumns>columns.size()) throw new IllegalArgumentException("시트 설정 오류");
            this.columns=Collections.unmodifiableList(new ArrayList<>(columns)); this.freezeColumns=freezeColumns;
            filterKeys=new boolean[columns.size()];
            for(int i=0;i<columns.size();i++)filterKeys[i]=identity(columns.get(i),language);
            List<List<Object>> copy=new ArrayList<>();
            for(List<Object> row:rows) {
                if(row.size()!=columns.size()||!(row.get(0) instanceof String)||((String)row.get(0)).isEmpty()) throw new IllegalArgumentException("행 스키마/ID 오류");
                for(Object v:row) if(!(v instanceof String||v instanceof Integer||v instanceof Long)) throw new IllegalArgumentException("지원하지 않는 셀 타입");
                copy.add(Collections.unmodifiableList(new ArrayList<>(row)));
            }
            this.rows=Collections.unmodifiableList(copy);
        }
    }

    /** 제품 계약: 행 상한을 넘으면 별도 파일 파트에 기록한다. 각 통합 파일은 단일 논리 시트만 유지한다. */
    public Map<String,List<String>> writeParts(Path target,List<Sheet> logical)throws IOException{
        if(logical.isEmpty())throw new IllegalArgumentException("빈 통합문서");
        Map<String,List<Sheet>> groups=new LinkedHashMap<>();int count=1;for(Sheet sheet:logical){if(groups.containsKey(sheet.name))throw new IllegalArgumentException("중복 시트명");List<Sheet> parts=partition(Collections.singletonList(sheet));groups.put(sheet.name,parts);count=Math.max(count,parts.size());}
        Map<String,List<String>> result=new LinkedHashMap<>();String filename=target.getFileName().toString();if(!filename.endsWith(".xlsx"))throw new IllegalArgumentException("XLSX 확장자 필요");
        List<Path> written=new ArrayList<>();try{for(int n=0;n<count;n++){Path output=n==0?target:target.resolveSibling(filename.substring(0,filename.length()-5)+String.format(Locale.ROOT,"-part%03d.xlsx",n+1));List<Sheet> sheets=new ArrayList<>();for(Sheet original:logical){List<Sheet> parts=groups.get(original.name);if(n<parts.size()){Sheet part=parts.get(n);sheets.add(new Sheet(original.name,part.title,part.notice,part.columns,part.rows,part.freezeColumns,part.language,part.compact));}else sheets.add(new Sheet(original.name,original.title,original.notice,original.columns,Collections.emptyList(),original.freezeColumns,original.language,original.compact));}List<String> names=writePartitioned(output,sheets);written.add(output);result.put(output.getFileName().toString(),names);}return Collections.unmodifiableMap(result);}
        catch(IOException|RuntimeException ex){for(Path file:written)try{Files.deleteIfExists(file);}catch(IOException cleanup){ex.addSuppressed(cleanup);}throw ex;}
    }
    /** 새 XLSX를 작성한다. 실패한 임시 파일을 제거하고 기존 결과는 덮어쓰지 않는다. */
    public List<String> write(Path target,List<Sheet> sheets) throws IOException {
        return writePartitioned(target,partition(sheets));
    }
    /** 고정 API 목록은 첫 행을 헤더로 사용하며 행 상한을 넘으면 파일을 만들지 않는다. */
    List<String> writeApi(Path target,Sheet sheet) throws IOException {
        if(sheet.rows.size()>(long)rowLimit-1)throw new IOException("API 통합 시트의 행 상한 초과");
        return writeWorkbook(target,Collections.singletonList(sheet),true);
    }

    boolean fitsApiRows(int count){return count<rowLimit;}

    private List<String> writePartitioned(Path target,List<Sheet> sheets)throws IOException{
        return writeWorkbook(target,sheets,false);
    }

    private List<String> writeWorkbook(Path target,List<Sheet> sheets,boolean api)throws IOException{
        if(sheets.isEmpty()) throw new IllegalArgumentException("빈 통합문서");
        Set<String> names=new HashSet<>();
        for(Sheet s:sheets) if(!names.add(s.name.toLowerCase(Locale.ROOT))) throw new IllegalArgumentException("중복 시트명");
        Path abs=target.toAbsolutePath().normalize();
        if(Files.exists(abs,LinkOption.NOFOLLOW_LINKS)) throw new FileAlreadyExistsException(abs.toString());
        Path temp=PrivateOutput.temporaryWorkbook(abs.getParent());
        try {
            try(ZipOutputStream z=new ZipOutputStream(new BufferedOutputStream(Files.newOutputStream(temp)))) {
                StringBuilder types=new StringBuilder(XML+"<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/><Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>");
                StringBuilder book=new StringBuilder(XML+"<workbook xmlns=\""+NS+"\" xmlns:r=\""+REL+"\"><bookViews><workbookView/></bookViews><sheets>");
                StringBuilder rels=new StringBuilder(XML+"<Relationships xmlns=\""+PKG+"\">");
                for(int i=1;i<=sheets.size();i++) {
                    types.append("<Override PartName=\"/xl/worksheets/sheet").append(i).append(".xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>");
                    book.append("<sheet name=\"").append(xml(sheets.get(i-1).name)).append("\" sheetId=\"").append(i).append("\" r:id=\"rId").append(i).append("\"/>");
                    rels.append("<Relationship Id=\"rId").append(i).append("\" Type=\"").append(REL).append("/worksheet\" Target=\"worksheets/sheet").append(i).append(".xml\"/>");
                }
                rels.append("<Relationship Id=\"rIdStyles\" Type=\"").append(REL).append("/styles\" Target=\"styles.xml\"/></Relationships>");
                entry(z,"[Content_Types].xml",types.append("</Types>").toString());
                entry(z,"_rels/.rels",XML+"<Relationships xmlns=\""+PKG+"\"><Relationship Id=\"rId1\" Type=\""+REL+"/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>");
                entry(z,"xl/workbook.xml",book.append("</sheets></workbook>").toString());
                entry(z,"xl/_rels/workbook.xml.rels",rels.toString());
                entry(z,"xl/styles.xml",styles(api));
                if(api)writeApiSheet(z,sheets.get(0));
                else for(int i=1;i<=sheets.size();i++) writeSheet(z,i,sheets.get(i-1));
            }
            // 기존 대상이 생긴 경우 이동이 실패하도록 REPLACE_EXISTING을 사용하지 않는다.
            RunCancellation.check();
            Files.move(temp,abs);
        } finally { Files.deleteIfExists(temp); }
        List<String> physicalNames=new ArrayList<>();for(Sheet sheet:sheets)physicalNames.add(sheet.name);return Collections.unmodifiableList(physicalNames);
    }

    /** 모든 데이터와 빈 비고를 스타일이 있는 실제 셀로 기록한다. */
    private static void writeApiSheet(ZipOutputStream zip,Sheet sheet)throws IOException {
        start(zip,"xl/worksheets/sheet1.xml");
        Writer out=new BufferedWriter(new OutputStreamWriter(zip,StandardCharsets.UTF_8));
        int count=sheet.columns.size(), last=sheet.rows.size()+1;
        out.write(XML+"<worksheet xmlns=\""+NS+"\"><dimension ref=\"A1:"+col(count)+last+"\"/>"
                +"<sheetViews><sheetView showGridLines=\"0\" workbookViewId=\"0\"><pane xSplit=\"2\" ySplit=\"1\" topLeftCell=\"C2\" activePane=\"bottomRight\" state=\"frozen\"/></sheetView></sheetViews>"
                +"<sheetFormatPr defaultRowHeight=\"34\"/><cols>");
        for(int i=0;i<count;i++)out.write("<col min=\""+(i+1)+"\" max=\""+(i+1)+"\" width=\""+sheet.columns.get(i).width+"\" customWidth=\"1\"/>");
        out.write("</cols><sheetData><row r=\"1\" ht=\"36\" customHeight=\"1\">");
        for(int i=0;i<count;i++)out.write(cell(col(i+1)+"1",sheet.columns.get(i).title,API_HEADER_STYLES[i]));
        out.write("</row>");
        int line=1;
        for(List<Object> values:sheet.rows){
            RunCancellation.check();
            line++;
            int lines=1;
            StringBuilder cells=new StringBuilder();
            for(int i=0;i<count;i++){
                String value=values.get(i).toString();
                int stripe=line%2==0?0:1;
                boolean centered=i==0||i==2||i==10||i==11;
                int style=i==12?11+stripe:i==6?value.equals("Y")?21:value.equals("N")?22:23:centered?19+stripe:4+stripe;
                if(i!=12&&lines<4)lines=Math.max(lines,displayLines(value,textWidth(sheet.columns.get(i))));
                appendCell(cells,col(i+1)+line,value,style);
            }
            out.write("<row r=\""+line+"\" ht=\""+(lines>=4?48:lines==3?46:34)+"\" customHeight=\"1\">"+cells+"</row>");
        }
        out.write("</sheetData><autoFilter ref=\"A1:"+col(count)+last+"\"/></worksheet>");
        out.flush();
        zip.closeEntry();
    }

    private static int displayWidth(String value){
        int width=0;
        for(int i=0;i<value.length();i++)width+=value.charAt(i)>=0x2E80?2:1;
        return width;
    }
    private static int displayLines(String value,int width){
        int lines=0;
        for(String part:value.split("\n",-1)){
            lines+=Math.max(1,(displayWidth(part)+width-1)/width);
            if(lines>=4)return 4;
        }
        return lines;
    }

    /** 시트 XML을 행 단위로 기록하며, 장문은 식별자를 반복하는 연속행에 보존한다. */
    private static void writeSheet(ZipOutputStream z,int index,Sheet s) throws IOException {
        start(z,"xl/worksheets/sheet"+index+".xml");
        Writer w=new BufferedWriter(new OutputStreamWriter(z,StandardCharsets.UTF_8));
        int n=s.columns.size()+1;
        w.write(XML+"<worksheet xmlns=\""+NS+"\"><sheetPr><outlinePr summaryBelow=\"0\" summaryRight=\"1\"/></sheetPr><sheetViews><sheetView showGridLines=\"0\" workbookViewId=\"0\"><pane xSplit=\""+s.freezeColumns+"\" ySplit=\"3\" topLeftCell=\""+col(s.freezeColumns+1)+"4\" activePane=\"bottomRight\" state=\"frozen\"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight=\"34\""+(s.compact?" outlineLevelRow=\"1\"":"")+"/><cols>");
        for(int i=0;i<s.columns.size();i++){
            Column c=s.columns.get(i);
            boolean boundary=i>0&&s.columns.get(i-1).group==1&&c.group==0;
            w.write("<col min=\""+(i+1)+"\" max=\""+(i+1)+"\" width=\""+c.width+"\" customWidth=\"1\" outlineLevel=\""+c.group+"\""+(s.compact&&c.group==1?" hidden=\"1\"":"")+(s.compact&&boundary?" collapsed=\"1\"":"")+"/>");
        }
        w.write("<col min=\""+n+"\" max=\""+n+"\" width=\"16\" customWidth=\"1\""+(s.compact&&s.columns.get(n-2).group==1?" collapsed=\"1\"":"")+"/></cols><sheetData>");
        // 제목과 범위 안내는 첫 행부터 표시하여 부분 분석을 정식 결과로 오인하지 않게 한다.
        // 제목 병합을 고정 영역 안으로 제한한다. 수평 스크롤 시 병합 셀이 창 경계를 넘지 않게 한다.
        int bannerEnd=s.freezeColumns;int bannerWidth=0;for(int i=0;i<bannerEnd;i++)bannerWidth+=s.columns.get(i).width;
        int noticeHeight=42;for(CellLayout.Chunk chunk:CellLayout.plan(s.notice,Math.max(12,Math.min(100,bannerWidth-4))))noticeHeight=Math.max(noticeHeight,chunk.heightPt);
        int titleHeight=36;for(CellLayout.Chunk chunk:CellLayout.plan(s.title,Math.max(12,Math.min(100,(bannerWidth-4)*2/3))))titleHeight=Math.min(390,Math.max(titleHeight,chunk.estimatedLines*29+12));
        w.write("<row r=\"1\" ht=\""+titleHeight+"\" customHeight=\"1\">"+cell("A1",s.title,1));for(int i=2;i<=n;i++)w.write(cell(col(i)+"1","",1));w.write("</row><row r=\"2\" ht=\""+noticeHeight+"\" customHeight=\"1\">"+cell("A2",s.notice,2));for(int i=2;i<=n;i++)w.write(cell(col(i)+"2","",2));w.write("</row>");
        int headerHeight=54;
        for(Column c:s.columns) for(CellLayout.Chunk ch:CellLayout.plan(c.title,textWidth(c))) headerHeight=Math.max(headerHeight,ch.heightPt);
        w.write("<row r=\"3\" ht=\""+headerHeight+"\" customHeight=\"1\">");
        for(int i=0;i<s.columns.size();i++) w.write(cell(col(i+1)+"3",s.columns.get(i).title,3));
        w.write(cell(col(n)+"3",s.language.text("연속행 번호"),3)+"</row>");
        int r=3, logical=0;
        String[] columnNames=new String[n];boolean[] repeat=new boolean[n-1],editable=new boolean[n-1];
        Set<String> inputKeys=new HashSet<>();
        for(String title:Arrays.asList("담당자","조치 상태","검토 의견"))inputKeys.add(s.language.text(title));
        for(int i=0;i<n;i++){
            columnNames[i]=col(i+1);
            if(i<n-1){repeat[i]=s.filterKeys[i];editable[i]=inputKeys.contains(s.columns.get(i).title);}
        }
        for(List<Object> row:s.rows) {
            RunCancellation.check();
            logical++; int count=1,visibleRows=1;
            List<List<CellLayout.Chunk>> chunks=new ArrayList<>();
            for(int i=0;i<row.size();i++) {
                int width=textWidth(s.columns.get(i));
                boolean detail=s.columns.get(i).group==1;
                List<CellLayout.Chunk> plan=CellLayout.plan(row.get(i).toString(),width);
                if(i==0&&plan.size()!=1) throw new IllegalArgumentException("식별자 표시 폭 초과");
                chunks.add(plan);count=Math.max(count,plan.size());
                if(!detail)visibleRows=Math.max(visibleRows,plan.size());
            }
            if((long)r+count>MAX_ROWS) throw new IOException("시트 행 상한 초과: 파트 분할 구현 필요");
            for(int k=0;k<count;k++) {
                r++;int height=34;
                StringBuilder rowXml=new StringBuilder();
                for(int i=0;i<row.size();i++) {
                    List<CellLayout.Chunk> list=chunks.get(i); int part=(i==0||(repeat[i]&&list.size()==1))?0:k;
                    if(part>=list.size()) continue;
                    CellLayout.Chunk chunk=list.get(part);
                    height=Math.max(height,chunk.heightPt);
                    Object value=row.get(i) instanceof String?chunk.text:row.get(i);
                    appendCell(rowXml,columnNames[i]+r,value,editable[i]?10:style(value,logical));
                }
                appendCell(rowXml,columnNames[n-1]+r,(k+1)+"/"+count,logical%2==0?5:4);
                String outline=s.compact&&k>=visibleRows?" hidden=\"1\" outlineLevel=\"1\"":
                        s.compact&&visibleRows<count&&k==visibleRows-1?" collapsed=\"1\"":"";
                w.write("<row r=\""+r+"\" ht=\""+height+"\" customHeight=\"1\""+outline+">"+rowXml+"</row>");
            }
        }
        w.write("</sheetData><autoFilter ref=\"A3:"+col(n)+r+"\"/>"+(bannerEnd>1?"<mergeCells count=\"2\"><mergeCell ref=\"A1:"+col(bannerEnd)+"1\"/><mergeCell ref=\"A2:"+col(bannerEnd)+"2\"/></mergeCells>":"")+"</worksheet>");
        w.flush();z.closeEntry();
    }

    /** 상태 텍스트 자체를 보존하면서 가독성 색상을 적용한다. */
    private static int style(Object value,int logical) {
        if("Y".equals(value))return 6;if("N".equals(value))return 7;if("U".equals(value)||"PARTIAL".equals(value)||"UNSUPPORTED".equals(value))return 8;
        if("HIGH".equals(value)||"CRITICAL".equals(value))return 9;
        return logical%2==0?5:4;
    }
    /** 텍스트는 항상 inlineStr로 기록한다. 수식으로 해석될 가능성을 차단한다. */
    private static String cell(String ref,Object value,int style) {
        StringBuilder b=new StringBuilder();appendCell(b,ref,value,style);return b.toString();
    }
    private static void appendCell(StringBuilder b,String ref,Object value,int style){
        b.append("<c r=\"").append(ref).append("\" s=\"").append(style).append('"');
        if(value instanceof Integer||value instanceof Long){b.append("><v>").append(value).append("</v></c>");return;}
        b.append(" t=\"inlineStr\"><is><t xml:space=\"preserve\">");appendXml(b,(String)value);b.append("</t></is></c>");
    }
    /** XML and Excel escape semantics are identical for small metadata and streamed cells. */
    private static String xml(String text){StringBuilder b=new StringBuilder();appendXml(b,text);return b.toString();}
    private static boolean escapeToken(String s,int i){
        if(i+6>=s.length()||s.charAt(i+1)!='x'||s.charAt(i+6)!='_')return false;
        for(int j=i+2;j<i+6;j++){char c=s.charAt(j);if(!(c>='0'&&c<='9'||c>='a'&&c<='f'||c>='A'&&c<='F'))return false;}return true;
    }
    private static void appendXml(StringBuilder b,String text){
        for(int i=0;i<text.length();) {
            int c=text.codePointAt(i);
            if(c==95&&escapeToken(text,i))b.append("_x005F_");
            else if(c=='&')b.append("&amp;");else if(c=='<')b.append("&lt;");else if(c=='>')b.append("&gt;");else if(c=='\"')b.append("&quot;");else if(c=='\r')b.append("&#13;");
            else if(c==9||c==10||(c>=32&&c<=0xD7FF)||(c>=0xE000&&c<=0xFFFD)||(c>=0x10000&&c<=0x10FFFF))b.appendCodePoint(c);
            else throw new IllegalArgumentException("XML 문자 제한");
            i+=Character.charCount(c);
        }
    }
    /** 1부터 시작하는 Excel 컬럼 번호를 A, Z, AA 형식으로 변환한다. */
    private static String col(int n) {StringBuilder b=new StringBuilder();while(n>0){n--;b.append((char)('A'+n%26));n/=26;}return b.reverse().toString();}
    /** 재현성에 유리하도록 ZIP 엔트리 날짜를 고정한다. */
    private static void start(ZipOutputStream z,String name)throws IOException{ZipEntry e=new ZipEntry(name);e.setTime(315532800000L);z.putNextEntry(e);}
    /** 작은 정적 XML 파트를 UTF-8로 작성한다. */
    private static void entry(ZipOutputStream z,String name,String xml)throws IOException{start(z,name);z.write(xml.getBytes(StandardCharsets.UTF_8));z.closeEntry();}
    /** 네이비 제목, 고대비 헤더, 교차 행 및 상태 색상의 최소 OOXML 스타일 정의. */
    private static String styles(boolean api){
        StringBuilder b=new StringBuilder(XML+"<styleSheet xmlns=\""+NS+"\"><fonts count=\"4\"><font><sz val=\"11\"/><color rgb=\"FF19344D\"/><name val=\"Malgun Gothic\"/></font><font><b/><sz val=\"18\"/><color rgb=\"FFFFFFFF\"/><name val=\"Malgun Gothic\"/></font><font><b/><sz val=\"11\"/><color rgb=\"FFFFFFFF\"/><name val=\"Malgun Gothic\"/></font><font><b/><sz val=\"11\"/><color rgb=\"FF19344D\"/><name val=\"Malgun Gothic\"/></font></fonts><fills count=\""+(api?17:10)+"\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill>");
        for(String color:Arrays.asList("19344D","294B67","EAF1F6","FFFFFF","DCEFE3","FCE8C5","FADDDD","E8ECFA"))b.append("<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF").append(color).append("\"/><bgColor indexed=\"64\"/></patternFill></fill>");
        if(api){
            for(String color:API_HEADER_COLORS)fill(b,color);
            fill(b,"FFF2CC");
        }
        b.append("</fills><borders count=\"2\"><border><left/><right/><top/><bottom/><diagonal/></border><border><left style=\"thin\"><color rgb=\"FFDCE3EA\"/></left><right style=\"thin\"><color rgb=\"FFDCE3EA\"/></right><top style=\"thin\"><color rgb=\"FFDCE3EA\"/></top><bottom style=\"thin\"><color rgb=\"FFDCE3EA\"/></bottom><diagonal/></border></borders><cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs><cellXfs count=\"").append(api?24:11).append("\">");
        int[][] pairs={{0,0},{1,2},{3,4},{2,3},{0,5},{0,4},{3,6},{0,5},{3,7},{3,8},{0,9},{0,5},{0,4}};
        for(int i=0;i<(api?13:11);i++)b.append("<xf numFmtId=\"0\" fontId=\"").append(pairs[i][0]).append("\" fillId=\"").append(pairs[i][1]).append("\" borderId=\"").append(i>=3?1:0).append("\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\" applyBorder=\"1\" applyAlignment=\"1\"><alignment vertical=\"").append(api?"center":"top").append("\" horizontal=\"").append(api&&i==3?"center":"left").append("\" wrapText=\"").append(i>=11?0:1).append("\" indent=\"").append(api&&i==3?0:1).append("\"/></xf>");
        if(api){
            for(int i=0;i<API_HEADER_COLORS.length;i++)centerStyle(b,2,10+i);
            centerStyle(b,0,5);
            centerStyle(b,0,4);
            centerStyle(b,3,7);
            centerStyle(b,3,6);
            centerStyle(b,3,16);
        }
        return b.append("</cellXfs><cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>").toString();
    }
    private static void fill(StringBuilder xml,String color){
        xml.append("<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF").append(color).append("\"/><bgColor indexed=\"64\"/></patternFill></fill>");
    }
    private static void centerStyle(StringBuilder xml,int font,int fill){
        xml.append("<xf numFmtId=\"0\" fontId=\"").append(font).append("\" fillId=\"").append(fill)
                .append("\" borderId=\"1\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\" applyBorder=\"1\" applyAlignment=\"1\">")
                .append("<alignment vertical=\"center\" horizontal=\"center\" wrapText=\"1\"/></xf>");
    }
}
