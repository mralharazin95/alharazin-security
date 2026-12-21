<?php

namespace App\Http\Controllers;

class CommentController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth')->except(['index']);
    }

    public function index() { return view('comments.index'); }
    public function store() { return redirect('/comments'); }
    public function destroy($id) { return redirect('/comments'); }
}
