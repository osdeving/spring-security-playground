import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class IdpConfig {
    private String name;
    private String issuerUri;
    private String clientId;
    private String clientSecret;
    private String password;
}
