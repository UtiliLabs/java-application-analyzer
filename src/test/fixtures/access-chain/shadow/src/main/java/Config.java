package fixture.shadow;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.http.HttpMethod;
class Config { private Fake HttpMethod; @Bean SecurityFilterChain first(HttpSecurity h){return h.authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.GET,"/same").permitAll().anyRequest().authenticated()).build();} } class Fake { String GET; }
