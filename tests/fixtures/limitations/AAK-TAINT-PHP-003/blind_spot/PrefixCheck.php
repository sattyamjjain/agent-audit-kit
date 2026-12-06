<?php

use Mcp\Capability\Attribute\McpTool;

final class Tools
{
    #[McpTool(name: 'run')]
    public function run(string $command): string
    {
        $real = realpath('/srv/data/' . $command);
        if (!str_starts_with($real, '/srv/data')) {
            throw new \RuntimeException('outside');
        }
        file_get_contents($real);
        return 'ok';
    }
}
