<?php

namespace App\Controller;

#[Route('/admin')]
#[IsGranted('ROLE_ADMIN')]
class AdminController extends AbstractController
{
    #[Route('/users', methods: ['GET'])]
    public function users() { return $this->json([]); }

    #[Route('/users/{id}', methods: ['DELETE'])]
    public function deleteUser(int $id) { return $this->json(null, 204); }
}
