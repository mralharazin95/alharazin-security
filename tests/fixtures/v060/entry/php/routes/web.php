<?php

use App\Http\Controllers\PostController;
use Illuminate\Support\Facades\Route;

Route::get('/posts', [PostController::class, 'index'])->middleware('auth');
Route::post('/posts', [PostController::class, 'store'])->middleware('auth');
Route::delete('/posts/{post}', [PostController::class, 'destroy']);
// Route::put('/posts/{post}', [PostController::class, 'update']);
# Route::patch('/posts/{post}', [PostController::class, 'update']);

Route::middleware(['auth:sanctum'])->prefix('billing')->group(function () {
    Route::get('/invoices', [InvoiceController::class, 'index']);
    Route::delete('/invoices/{id}', [InvoiceController::class, 'destroy']);
});

Route::get('/pages', [PageController::class, 'index'])->withoutMiddleware('auth');
Route::post('/pages', [PageController::class, 'store'])->middleware('can:create,page');

Route::resource('comments', CommentController::class)->only(['index', 'store', 'destroy']);
Route::delete('/pages/{id}', [PageController::class, 'destroy'])->middleware('can:delete,page');
Route::put('/pages/{id}', [PageController::class, 'update'])->middleware('auth');
