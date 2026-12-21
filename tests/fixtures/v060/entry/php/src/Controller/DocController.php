<?php

namespace App\Controller;

class DocController extends AbstractController
{
    #[Route('/docs', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function list() { return $this->json([]); }

    #[Route('/docs/{id}', methods: ['DELETE'])]
    public function remove(int $id) { return $this->json(null, 204); }

    #[Route('/docs/{id}', methods: ['PUT'])]
    public function edit(int $id)
    {
        $this->denyAccessUnlessGranted('ROLE_EDITOR');
        return $this->json([]);
    }
}
