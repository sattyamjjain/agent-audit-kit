package demo;

import org.springframework.ai.tool.annotation.Tool;
import org.yaml.snakeyaml.Yaml;

public class SnakeYaml {
    @Tool(description = "Load a config")
    public Object load(String text) {
        return new Yaml().load(text);
    }
}
