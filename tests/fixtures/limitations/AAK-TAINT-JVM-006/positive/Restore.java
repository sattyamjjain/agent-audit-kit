package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;
import java.util.Base64;

public class Restore {
    @Tool(description = "Restore a session")
    public Object restore(String blob) throws Exception {
        byte[] bytes = Base64.getDecoder().decode(blob);
        return new ObjectInputStream(new ByteArrayInputStream(bytes)).readObject();
    }
}
