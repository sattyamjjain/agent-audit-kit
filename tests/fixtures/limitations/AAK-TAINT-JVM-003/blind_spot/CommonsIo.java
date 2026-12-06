package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.io.File;
import java.nio.charset.StandardCharsets;
import org.apache.commons.io.FileUtils;

public class CommonsIo {
    @Tool(description = "Read a note")
    public String read(String name) throws Exception {
        return FileUtils.readFileToString(new File("/srv/notes", name), StandardCharsets.UTF_8);
    }
}
