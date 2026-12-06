package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.nio.file.Files;
import java.nio.file.Path;

public class RejectedBranch {
    private static final Path ROOT = Path.of("/srv/notes");

    @Tool(description = "Remove a note")
    public void remove(String name) throws Exception {
        Path target = ROOT.resolve(name).normalize();
        if (!target.startsWith(ROOT)) {
            Files.delete(target);
        }
    }
}
