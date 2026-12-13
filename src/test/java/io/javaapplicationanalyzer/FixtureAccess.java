package io.javaapplicationanalyzer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** 합성 요청의 게시를 검사하는 fixture에 명시적 공개 정책을 제공한다. */
final class FixtureAccess {
    private FixtureAccess(){}

    static void publicRoutes(Path source)throws IOException{
        String policy="import org.springframework.context.annotation.Bean; "
                +"import org.springframework.security.config.annotation.web.builders.HttpSecurity; "
                +"import org.springframework.security.web.SecurityFilterChain; "
                +"class FixturePolicy { @Bean SecurityFilterChain fixture(HttpSecurity http) throws Exception { "
                +"return http.authorizeHttpRequests(r -> r.anyRequest().permitAll()).build(); }}";
        Files.write(source.resolve("FixturePolicy.java"),policy.getBytes(StandardCharsets.UTF_8));
    }
}
