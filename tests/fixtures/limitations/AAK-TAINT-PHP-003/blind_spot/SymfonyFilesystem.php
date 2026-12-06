<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        $this->filesystem->remove('/srv/data/' . $command);
        return 'ok';
    }
}
