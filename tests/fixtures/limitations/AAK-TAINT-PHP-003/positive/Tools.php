<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        file_get_contents('/srv/data/' . $command);
        return 'ok';
    }
}
