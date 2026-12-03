package fixture.conditional;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.http.HttpMethod;
class Config { @Bean @Order(1) @Profile("dev") SecurityFilterChain first(HttpSecurity h){return h.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();} @Bean SecurityFilterChain second(HttpSecurity h){return h.authorizeHttpRequests(a -> a.anyRequest().denyAll()).build();} }
