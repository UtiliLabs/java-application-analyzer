package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import org.xml.sax.*;
import org.xml.sax.helpers.DefaultHandler;

/** XML 구조의 선언만 수집한다. SQL 본문, 속성값, 외부 엔티티를 노출하지 않는다. */
public final class XmlDeclarationAnalyzer implements SourceAnalyzer {
    private final long maxBytes;
    /** 기본 크기 제한을 적용한다. */
    public XmlDeclarationAnalyzer() { this(SourceScanner.MAX_BYTES); }
    /** 유효 분석 정책의 파일 상한을 적용한다. */
    public XmlDeclarationAnalyzer(long maxBytes) { if (maxBytes <= 0) throw new IllegalArgumentException("limit"); this.maxBytes = maxBytes; }
    /** XML 및 Maven POM만 전달받는다. 현재 POM 의존성 추출은 지원하지 않는다. */
    @Override
    public boolean supports(SourceFile f) { return f.kind.equals("XML") || f.relativePath.toLowerCase(Locale.ROOT).endsWith("pom.xml"); }
    /**
     * 안전한 SAX 설정으로 선언 구조만 파싱한다. 실패한 문서의 중간 결과는 폐기한다.
     * 공식 MyBatis DTD 선언은 외부 접근 없이 제거하고 나머지 DTD는 거부한다.
     */
    @Override
    public void analyze(SourceFile f, List<AnalysisResult.Declaration> out, List<Diagnostic> diagnostics) {
        List<AnalysisResult.Declaration> pending = new ArrayList<>();
        try (InputStream raw = f.open(); InputStream in = new Bounded(raw, maxBytes)) {
            // 외부 DTD, 엔티티, 스키마 및 XInclude에 의한 파일·네트워크 접근을 차단한다.
            SAXParserFactory factory = SAXParserFactory.newInstance(); factory.setNamespaceAware(true); factory.setXIncludeAware(false);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            XMLReader reader = factory.newSAXParser().getXMLReader();
            reader.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); reader.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            reader.setEntityResolver((publicId, systemId) -> { throw new SAXException("External entity blocked"); });
            DefaultHandler handler = new DefaultHandler() {
                Locator locator; int depth; boolean mapper;
                /** 파서가 제공하는 위치를 기록한다. 시작 태그의 정확한 시작 위치는 아니다. */
                @Override public void setDocumentLocator(Locator loc) { locator=loc; }
                /** 깊이와 선언 수를 제한하며 mapper 직계 선언만 수집한다. */
                @Override public void startElement(String uri,String local,String q,Attributes a) throws SAXException {
                    if (++depth > 128) throw new SAXException("XML depth limit");
                    String tag = local.isEmpty() ? q : local;
                    if (depth == 1) mapper = tag.equals("mapper") && uri.isEmpty();
                    if (mapper && depth == 2 && Arrays.asList("select","insert","update","delete","resultMap","sql").contains(tag)) {
                        // 선언 유형과 위치만 내보낸다. ID 속성의 실제 문자열은 현재 내보내지 않는다.
                        if (pending.size() >= 10000) throw new SAXException("XML declaration limit");
                        pending.add(new AnalysisResult.Declaration("MAPPER_"+tag.toUpperCase(Locale.ROOT),f.relativePath,tag,locator.getLineNumber(),locator.getColumnNumber()));
                    }
                }
                /** 요소 종료 시 깊이 카운터를 복원한다. */
                @Override public void endElement(String uri,String local,String q) { depth--; }
                /** 문서 오류를 무시하지 않고 전체 문서의 선언 수집을 취소한다. */
                @Override public void error(SAXParseException e) throws SAXException { throw e; }
                /** 치명적인 XML 파싱 오류를 상위 진단 처리기로 전달한다. */
                @Override public void fatalError(SAXParseException e) throws SAXException { throw e; }
            };
            // 파싱 완료 전에는 공용 결과 목록에 반영하지 않는다.
            reader.setContentHandler(handler); reader.setErrorHandler(handler);
            // ASCII 호환 XML의 인코딩과 BOM을 변경하지 않고 공식 선언의 바이트만 제거한다.
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] bytes = new byte[8192]; int count;
            while ((count = in.read(bytes)) != -1) buffer.write(bytes, 0, count);
            String rawXml = new String(buffer.toByteArray(), StandardCharsets.ISO_8859_1);
            byte[] safe = MapperXmlProlog.strip(rawXml).getBytes(StandardCharsets.ISO_8859_1);
            reader.parse(new InputSource(new ByteArrayInputStream(safe)));
            // 스트림 종료 시 파일 속성 재검증도 통과해야 선언을 반영한다.
            in.close(); out.addAll(pending);
        // 예외 메시지에 포함될 수 있는 소스 문자열·절대 경로는 외부에 내보내지 않는다.
        } catch (java.util.concurrent.CancellationException cancelled){throw cancelled;}catch (IOException | SAXException | ParserConfigurationException | RuntimeException e){
            diagnostics.add(new Diagnostic("XML_PARTIAL", f.relativePath, Confidence.PARTIAL, "XML 안전 파싱 실패 또는 제한 도달(DTD 포함)", "원본을 변경하지 말고 안전한 DTD 처리 및 분석 지원 범위를 확인하세요."));
        }
    }
    /** 탐색 이후 파일 크기가 바뀌어도 실제 읽기량을 제한하는 스트림. */
    private static final class Bounded extends FilterInputStream {
        long count;
        private final long limit;
        /** 원본 스트림을 감싸며 닫기 책임을 함께 위임한다. */
        Bounded(InputStream in, long limit) { super(in); this.limit = limit; }
        /** 누적 읽기·건너뛰기 바이트를 검사한다. */
        private void add(long n) throws IOException { if(n>0 && (count+=n)>limit) throw new IOException("limit"); }
        /** 단일 바이트 읽기도 제한에 포함한다. */
        @Override public int read() throws IOException { int v=super.read(); if(v!=-1)add(1); return v; }
        /** 버퍼 읽기는 실제 읽은 바이트만 누적한다. */
        @Override public int read(byte[] b,int off,int len) throws IOException { int n=super.read(b,off,len); add(n); return n; }
        /** 건너뛴 바이트 역시 제한을 우회하지 못하게 한다. */
        @Override public long skip(long n) throws IOException { long k=super.skip(n); add(k); return k; }
    }
}
