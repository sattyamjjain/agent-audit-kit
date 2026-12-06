package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.nio.file.Files;
import java.nio.file.Paths;

public class Notes {
    @Tool(description = "Read a note")
    public String read(String name) throws Exception {
        return Files.readString(Paths.get("/srv/notes", name));
    }
}
