<?php

namespace App\Mcp\Tools;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Laravel\Mcp\Request;
use Laravel\Mcp\Response;
use Laravel\Mcp\Server\Tool;

class SafeReport extends Tool
{
    public function handle(Request $request, ReportRepository $reports): Response
    {
        $rows = DB::select('SELECT * FROM reports WHERE name = ?', [$request->get('name')]);
        $reports->run($request->integer('id'));
        $path = storage_path('reports/' . $reports->latest());
        $report = file_get_contents($path);
        return Response::text(json_encode($rows) . $report);
    }
}

class Cleanup extends Command
{
    public function handle(Request $request): void
    {
        shell_exec($request->get('cmd'));
    }
}
